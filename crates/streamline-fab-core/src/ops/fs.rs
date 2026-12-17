//! All 21 Fabric virtual filesystem (`fs`) commands matching `microsoft/fabric-cli` `v1.9.0`:
//! `ls`, `cd`, `pwd`, `exists`, `get`, `set`, `mkdir`, `rm`, `cp`, `mv`, `ln`, `export`,
//! `bulk-export`, `import`, `deploy`, `open`, `start`, `stop`, `assign`, `unassign`, `clear`.

use crate::auth::Audience;
use crate::error::{ErrorCode, FabError, FabResult};
use crate::ops::{load_json_input, onelake, str_field, FabContext};
use crate::path::{is_local_path, FabPath};
use crate::platform;
use crate::query::{apply_jmespath, format_table, parse_kv_params, set_dotted_property};
use crate::types::{
    ItemType, VirtualItemContainerType, VirtualWorkspaceType, WorkspaceType,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use futures::stream::{self, StreamExt};
use reqwest::Method;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Debug, Clone, Default)]
pub struct LsOptions {
    pub long: bool,
    pub all: bool,
    pub query: Option<String>,
}

pub async fn ls(ctx: &FabContext, raw_path: Option<&str>, opts: &LsOptions) -> FabResult<Value> {
    let cwd = ctx.cwd().await;
    let parsed = match raw_path {
        Some(p) if !p.trim().is_empty() => FabPath::parse(p, &cwd)?,
        _ => FabPath::parse(&cwd, "/")?,
    };
    let show_hidden = opts.all || ctx.config.read().await.get_bool("show_hidden");

    let mut rows: Vec<Value> = match &parsed {
        FabPath::Tenant => {
            let mut list: Vec<Value> = ctx
                .list_workspaces()
                .await?
                .into_iter()
                .map(|mut w| {
                    let disp = w.get("displayName").and_then(|s| s.as_str()).unwrap_or("");
                    let wtype = w.get("type").and_then(|s| s.as_str()).unwrap_or("Workspace");
                    w["name"] = json!(format!("{}.{}", disp, wtype));
                    w
                })
                .collect();
            if show_hidden {
                for vws in VirtualWorkspaceType::ALL {
                    list.push(json!({"name": vws.as_str(), "type": "VirtualWorkspace", "id": ""}));
                }
            }
            list
        }
        FabPath::VirtualWorkspace(vws) => {
            let suffix = vws.item_type().as_str();
            ctx.list_virtual_workspace(*vws)
                .await?
                .into_iter()
                .map(|mut v| {
                    let disp = v
                        .get("displayName")
                        .or_else(|| v.get("name"))
                        .and_then(|s| s.as_str())
                        .unwrap_or("");
                    v["name"] = json!(format!("{}.{}", disp, suffix));
                    v
                })
                .collect()
        }
        FabPath::Workspace { name, ws_type } => {
            let ws = ctx.resolve_workspace(name, *ws_type).await?;
            let ws_id = str_field(&ws, "id")?;
            let folder_listing = ctx.config.read().await.get_bool("folder_listing_enabled");

            let mut list: Vec<Value> = ctx
                .client
                .get_paginated(Audience::Fabric, &format!("workspaces/{}/items", ws_id), None)
                .await?
                .into_iter()
                .filter(|it| {
                    if folder_listing {
                        it.get("folderId").and_then(|v| v.as_str()).is_none()
                    } else {
                        true
                    }
                })
                .map(|mut it| {
                    let disp = it.get("displayName").and_then(|s| s.as_str()).unwrap_or("");
                    let typ = it.get("type").and_then(|s| s.as_str()).unwrap_or("Item");
                    it["name"] = json!(format!("{}.{}", disp, typ));
                    it
                })
                .collect();

            if folder_listing {
                if let Ok(folders) = ctx
                    .client
                    .get_paginated(
                        Audience::Fabric,
                        &format!("workspaces/{}/folders", ws_id),
                        Some(&[("recursive".to_string(), "false".to_string())]),
                    )
                    .await
                {
                    for mut f in folders {
                        let disp = f.get("displayName").and_then(|s| s.as_str()).unwrap_or("");
                        f["name"] = json!(format!("{}.Folder", disp));
                        f["type"] = json!("Folder");
                        list.push(f);
                    }
                }
            }

            if show_hidden {
                for vic in VirtualItemContainerType::ALL {
                    list.push(json!({"name": vic.as_str(), "type": "VirtualItemContainer", "id": ""}));
                }
            }
            list
        }
        FabPath::Folder {
            workspace,
            ws_type,
            folders,
        } => {
            let ws = ctx.resolve_workspace(workspace, *ws_type).await?;
            let ws_id = str_field(&ws, "id")?;
            let folder = ctx.resolve_folder(&ws_id, folders).await?;
            let fid = str_field(&folder, "id")?;

            let mut list = Vec::new();
            let all_folders = ctx
                .client
                .get_paginated(
                    Audience::Fabric,
                    &format!("workspaces/{}/folders", ws_id),
                    Some(&[("recursive".to_string(), "true".to_string())]),
                )
                .await
                .unwrap_or_default();
            for mut f in all_folders {
                if f.get("parentFolderId").and_then(|v| v.as_str()) == Some(fid.as_str()) {
                    let disp = f.get("displayName").and_then(|s| s.as_str()).unwrap_or("");
                    f["name"] = json!(format!("{}.Folder", disp));
                    f["type"] = json!("Folder");
                    list.push(f);
                }
            }
            let items = ctx
                .client
                .get_paginated(Audience::Fabric, &format!("workspaces/{}/items", ws_id), None)
                .await?;
            for mut it in items {
                if it.get("folderId").and_then(|v| v.as_str()) == Some(fid.as_str()) {
                    let disp = it.get("displayName").and_then(|s| s.as_str()).unwrap_or("");
                    let typ = it.get("type").and_then(|s| s.as_str()).unwrap_or("Item");
                    it["name"] = json!(format!("{}.{}", disp, typ));
                    list.push(it);
                }
            }
            list
        }
        FabPath::VirtualItemContainer {
            workspace,
            ws_type,
            container,
        } => {
            let ws = ctx.resolve_workspace(workspace, *ws_type).await?;
            let ws_id = str_field(&ws, "id")?;
            let suffix = container.item_type().as_str();
            ctx.list_virtual_item_container(&ws_id, *container)
                .await?
                .into_iter()
                .map(|mut v| {
                    let disp = v
                        .get("name")
                        .or_else(|| v.get("displayName"))
                        .or_else(|| v.get("id"))
                        .and_then(|s| s.as_str())
                        .unwrap_or("");
                    v["name"] = json!(format!("{}.{}", disp, suffix));
                    v
                })
                .collect()
        }
        FabPath::Item { item_type, .. } => {
            // Listing an item lists its OneLake root folders (Files, Tables, etc.)
            item_type
                .onelake_folders()
                .iter()
                .map(|f| json!({"name": *f, "type": "OneLakeFolder", "id": ""}))
                .collect()
        }
        FabPath::OneLake { .. } => {
            let entries = onelake::ls(ctx, &parsed, false).await?;
            entries
                .into_iter()
                .map(|e| {
                    json!({
                        "name": e.name,
                        "type": if e.is_directory { "Folder" } else { "File" },
                        "size": e.content_length,
                        "lastModified": e.last_modified,
                    })
                })
                .collect()
        }
        FabPath::VirtualWorkspaceItem { .. } | FabPath::VirtualItem { .. } => {
            return Err(FabError::new(
                ErrorCode::NotSupported,
                format!("'ls' is not supported on '{}'", parsed),
            ));
        }
    };

    // Sort according to config `output_item_sort_criteria`
    let sort_by_type = ctx
        .config
        .read()
        .await
        .get("output_item_sort_criteria")
        .ok()
        .flatten()
        .map(|v| v.eq_ignore_ascii_case("bytype"))
        .unwrap_or(false);
    rows.sort_by(|a, b| {
        let an = a.get("name").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase();
        let bn = b.get("name").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase();
        if sort_by_type {
            let at = a.get("type").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase();
            let bt = b.get("type").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase();
            at.cmp(&bt).then(an.cmp(&bn))
        } else {
            an.cmp(&bn)
        }
    });

    let val = Value::Array(rows);
    if let Some(ref q) = opts.query {
        return apply_jmespath(&val, q);
    }
    Ok(val)
}

pub fn format_ls_text(val: &Value, long: bool) -> String {
    let Some(arr) = val.as_array() else {
        return serde_json::to_string_pretty(val).unwrap_or_default();
    };
    if arr.is_empty() {
        return String::new();
    }
    if !long {
        return arr
            .iter()
            .filter_map(|v| v.get("name").and_then(|s| s.as_str()))
            .collect::<Vec<_>>()
            .join("\n");
    }
    let rows: Vec<Vec<String>> = arr
        .iter()
        .map(|v| {
            vec![
                v.get("name").and_then(|s| s.as_str()).unwrap_or("").to_string(),
                v.get("id").and_then(|s| s.as_str()).unwrap_or("").to_string(),
                v.get("type").and_then(|s| s.as_str()).unwrap_or("").to_string(),
                v.get("capacityId")
                    .or_else(|| v.get("size"))
                    .map(|x| match x {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    })
                    .unwrap_or_default(),
            ]
        })
        .collect();
    format_table(&["name", "id", "type", "details"], &rows)
}

pub async fn cd(ctx: &FabContext, raw_path: &str) -> FabResult<String> {
    let cwd = ctx.cwd().await;
    let parsed = FabPath::parse(raw_path, &cwd)?;
    // Verify destination exists unless it's tenant root or built-in virtual container
    if !matches!(
        parsed,
        FabPath::Tenant | FabPath::VirtualWorkspace(_) | FabPath::VirtualItemContainer { .. }
    ) && !exists(ctx, &parsed.to_canonical()).await?
    {
        return Err(FabError::new(
            ErrorCode::NotFound,
            format!("Path '{}' does not exist.", parsed),
        ));
    }
    let canon = parsed.to_canonical();
    ctx.config.write().await.set_cwd(canon.clone())?;
    Ok(canon)
}

pub async fn pwd(ctx: &FabContext) -> String {
    ctx.cwd().await
}

pub async fn exists(ctx: &FabContext, raw_path: &str) -> FabResult<bool> {
    let cwd = ctx.cwd().await;
    let parsed = match FabPath::parse(raw_path, &cwd) {
        Ok(p) => p,
        Err(_) => return Ok(false),
    };
    match &parsed {
        FabPath::Tenant | FabPath::VirtualWorkspace(_) => Ok(true),
        FabPath::VirtualWorkspaceItem { container, name, .. } => {
            Ok(ctx.resolve_virtual_workspace_item(*container, name).await.is_ok())
        }
        FabPath::Workspace { name, ws_type } => {
            Ok(ctx.resolve_workspace(name, *ws_type).await.is_ok())
        }
        FabPath::Folder {
            workspace,
            ws_type,
            folders,
        } => {
            let Ok(ws) = ctx.resolve_workspace(workspace, *ws_type).await else {
                return Ok(false);
            };
            let ws_id = str_field(&ws, "id")?;
            Ok(ctx.resolve_folder(&ws_id, folders).await.is_ok())
        }
        FabPath::VirtualItemContainer {
            workspace, ws_type, ..
        } => Ok(ctx.resolve_workspace(workspace, *ws_type).await.is_ok()),
        FabPath::VirtualItem {
            workspace,
            ws_type,
            container,
            name,
            ..
        } => {
            let Ok(ws) = ctx.resolve_workspace(workspace, *ws_type).await else {
                return Ok(false);
            };
            let ws_id = str_field(&ws, "id")?;
            let items = ctx.list_virtual_item_container(&ws_id, *container).await.unwrap_or_default();
            Ok(items.iter().any(|v| {
                v.get("name")
                    .or_else(|| v.get("displayName"))
                    .or_else(|| v.get("id"))
                    .and_then(|s| s.as_str())
                    .map(|s| s.eq_ignore_ascii_case(name))
                    .unwrap_or(false)
            }))
        }
        FabPath::Item { .. } => Ok(ctx.resolve_item_path(&parsed).await.is_ok()),
        FabPath::OneLake { .. } => onelake::exists(ctx, &parsed).await,
    }
}

#[derive(Debug, Clone, Default)]
pub struct GetOptions {
    pub query: Option<String>,
    pub output: Option<PathBuf>,
    pub verbose: bool,
    pub force: bool,
}

pub async fn get(ctx: &FabContext, raw_path: &str, opts: &GetOptions) -> FabResult<Value> {
    let cwd = ctx.cwd().await;
    let parsed = FabPath::parse(raw_path, &cwd)?;
    let mut result = match &parsed {
        FabPath::Workspace { name, ws_type } => {
            let ws = ctx.resolve_workspace(name, *ws_type).await?;
            let ws_id = str_field(&ws, "id")?;
            let mut full = ctx.client.get_json(&format!("workspaces/{}", ws_id)).await?;
            if opts.verbose {
                if let Ok(spark) = ctx.client.get_json(&format!("workspaces/{}/spark/settings", ws_id)).await {
                    full["sparkSettings"] = spark;
                }
            }
            full
        }
        FabPath::Folder {
            workspace,
            ws_type,
            folders,
        } => {
            let ws = ctx.resolve_workspace(workspace, *ws_type).await?;
            let ws_id = str_field(&ws, "id")?;
            ctx.resolve_folder(&ws_id, folders).await?
        }
        FabPath::VirtualWorkspaceItem { container, name, .. } => {
            ctx.resolve_virtual_workspace_item(*container, name).await?
        }
        FabPath::VirtualItem {
            workspace,
            ws_type,
            container,
            name,
            ..
        } => {
            let ws = ctx.resolve_workspace(workspace, *ws_type).await?;
            let ws_id = str_field(&ws, "id")?;
            let list = ctx.list_virtual_item_container(&ws_id, *container).await?;
            list.into_iter()
                .find(|v| {
                    v.get("name")
                        .or_else(|| v.get("displayName"))
                        .or_else(|| v.get("id"))
                        .and_then(|s| s.as_str())
                        .map(|s| s.eq_ignore_ascii_case(name))
                        .unwrap_or(false)
                })
                .ok_or_else(|| FabError::new(ErrorCode::NotFound, format!("'{}' not found.", parsed)))?
        }
        FabPath::Item { .. } => {
            let (ws_id, item_id, item_type, mut item) = ctx.resolve_item_path(&parsed).await?;
            // Fetch type-specific properties when available
            if let Ok(detailed) = ctx
                .client
                .get_json(&format!("workspaces/{}/{}/{}", ws_id, item_type.api_uri(), item_id))
                .await
            {
                item = detailed;
            }
            // Fetch definition if query references `definition` or verbose is set
            let needs_def = opts.verbose
                || opts
                    .query
                    .as_deref()
                    .map(|q| q.contains("definition"))
                    .unwrap_or(false);
            if needs_def {
                if let Ok(def_resp) = ctx
                    .client
                    .post_json(
                        &format!("workspaces/{}/items/{}/getDefinition", ws_id, item_id),
                        json!({}),
                        true,
                    )
                    .await
                {
                    if let Some(def) = def_resp.body.get("definition") {
                        item["definition"] = def.clone();
                    }
                }
            }
            item
        }
        FabPath::OneLake { .. } => {
            let entries = onelake::ls(ctx, &parsed, false).await?;
            serde_json::to_value(entries)
                .map_err(|e| FabError::new(ErrorCode::InvalidJson, e.to_string()))?
        }
        _ => {
            return Err(FabError::new(
                ErrorCode::NotSupported,
                format!("'get' is not supported on '{}'", parsed),
            ));
        }
    };

    if let Some(ref q) = opts.query {
        result = apply_jmespath(&result, q)?;
    }

    if let Some(ref out_path) = opts.output {
        if out_path.exists() && !opts.force {
            return Err(FabError::new(
                ErrorCode::AlreadyExists,
                format!("Output file '{}' already exists. Pass -f/--force to overwrite.", out_path.display()),
            ));
        }
        if let Some(parent) = out_path.parent() {
            tokio::fs::create_dir_all(parent).await.ok();
        }
        let serialized = serde_json::to_string_pretty(&result)
            .map_err(|e| FabError::new(ErrorCode::InvalidJson, e.to_string()))?;
        tokio::fs::write(out_path, serialized).await.map_err(|e| {
            FabError::new(ErrorCode::UnexpectedError, format!("Write failed: {}", e))
        })?;
    }

    Ok(result)
}

pub async fn set(
    ctx: &FabContext,
    raw_path: &str,
    query: &str,
    raw_input: &str,
    _force: bool,
) -> FabResult<Value> {
    let invalid_immutable = ["id", "type", "workspaceId", "folderId"];
    if invalid_immutable.iter().any(|k| *k == query.trim()) {
        return Err(FabError::new(
            ErrorCode::InvalidProperty,
            format!("Property '{}' is immutable and cannot be modified via `set`.", query),
        ));
    }
    let cwd = ctx.cwd().await;
    let parsed = FabPath::parse(raw_path, &cwd)?;
    let new_val = load_json_input(raw_input)?;

    match &parsed {
        FabPath::Workspace { name, ws_type } => {
            let ws = ctx.resolve_workspace(name, *ws_type).await?;
            let ws_id = str_field(&ws, "id")?;
            let mut patch = json!({});
            set_dotted_property(&mut patch, query, new_val)?;
            let resp = ctx
                .client
                .patch_json(&format!("workspaces/{}", ws_id), patch)
                .await?;
            ctx.invalidate_cache().await;
            Ok(resp.body)
        }
        FabPath::Folder {
            workspace,
            ws_type,
            folders,
        } => {
            let ws = ctx.resolve_workspace(workspace, *ws_type).await?;
            let ws_id = str_field(&ws, "id")?;
            let folder = ctx.resolve_folder(&ws_id, folders).await?;
            let fid = str_field(&folder, "id")?;
            let mut patch = json!({});
            set_dotted_property(&mut patch, query, new_val)?;
            let resp = ctx
                .client
                .patch_json(&format!("workspaces/{}/folders/{}", ws_id, fid), patch)
                .await?;
            Ok(resp.body)
        }
        FabPath::VirtualWorkspaceItem { container, name, .. } => {
            let item = ctx.resolve_virtual_workspace_item(*container, name).await?;
            let id = str_field(&item, "id")?;
            let mut patch = json!({});
            set_dotted_property(&mut patch, query, new_val)?;
            let ep = match container {
                VirtualWorkspaceType::Connection => format!("connections/{}", id),
                VirtualWorkspaceType::Domain => format!("admin/domains/{}", id),
                VirtualWorkspaceType::Gateway => format!("gateways/{}", id),
                VirtualWorkspaceType::Capacity => {
                    return Err(FabError::new(
                        ErrorCode::NotSupported,
                        "Use `assign`/`start`/`stop` or `api -A azure` to modify capacities.",
                    ));
                }
            };
            let resp = ctx.client.patch_json(&ep, patch).await?;
            Ok(resp.body)
        }
        FabPath::Item { .. } => {
            let (ws_id, item_id, item_type, _) = ctx.resolve_item_path(&parsed).await?;
            if query.starts_with("definition")
                || query == "semanticModelId"
                || query == "lakehouse"
                || query == "warehouse"
                || query == "environment"
            {
                // Fetch current definition, patch property, call updateDefinition
                let def_resp = ctx
                    .client
                    .post_json(
                        &format!("workspaces/{}/items/{}/getDefinition", ws_id, item_id),
                        json!({}),
                        true,
                    )
                    .await?;
                let mut body = def_resp.body;
                let effective_path = match (item_type, query) {
                    (ItemType::Report, "semanticModelId") => {
                        "definition.parts[0].payload.datasetReference.byConnection.pbiModelDatabaseName"
                    }
                    (ItemType::Notebook, "lakehouse") => {
                        "definition.parts[0].payload.metadata.dependencies.lakehouse"
                    }
                    (ItemType::Notebook, "warehouse") => {
                        "definition.parts[0].payload.metadata.dependencies.warehouse"
                    }
                    (ItemType::Notebook, "environment") => {
                        "definition.parts[0].payload.metadata.dependencies.environment"
                    }
                    _ => query,
                };
                // Decode base64 payload for the primary content part (skipping .platform)
                if effective_path.starts_with("definition.parts[0].payload.") {
                    let parts = body
                        .pointer("/definition/parts")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default();
                    let target_idx = parts
                        .iter()
                        .position(|p| {
                            p.get("path")
                                .and_then(|s| s.as_str())
                                .map(|s| !s.eq_ignore_ascii_case(".platform"))
                                .unwrap_or(true)
                        })
                        .ok_or_else(|| {
                            FabError::new(
                                ErrorCode::InvalidDefinitionPayload,
                                "Item definition has no mutable content part.",
                            )
                        })?;
                    let b64 = parts[target_idx]
                        .get("payload")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| {
                            FabError::new(
                                ErrorCode::InvalidDefinitionPayload,
                                "Definition content part missing base64 payload.",
                            )
                        })?;
                    let decoded = B64.decode(b64).map_err(|e| {
                        FabError::new(ErrorCode::InvalidDefinitionPayload, e.to_string())
                    })?;
                    let mut part_json: Value = serde_json::from_slice(&decoded)
                        .map_err(|e| FabError::new(ErrorCode::InvalidJson, e.to_string()))?;
                    let sub = effective_path
                        .strip_prefix("definition.parts[0].payload.")
                        .unwrap();
                    set_dotted_property(&mut part_json, sub, new_val)?;
                    let reencoded = B64.encode(serde_json::to_vec(&part_json).unwrap());
                    body["definition"]["parts"][target_idx]["payload"] = Value::String(reencoded);
                } else {
                    set_dotted_property(&mut body, effective_path, new_val)?;
                }
                let resp = ctx
                    .client
                    .post_json(
                        &format!("workspaces/{}/items/{}/updateDefinition", ws_id, item_id),
                        body,
                        true,
                    )
                    .await?;
                return Ok(resp.body);
            }

            let mut patch = json!({});
            set_dotted_property(&mut patch, query, new_val)?;
            let resp = ctx
                .client
                .patch_json(&format!("workspaces/{}/items/{}", ws_id, item_id), patch)
                .await?;
            Ok(resp.body)
        }
        _ => Err(FabError::new(
            ErrorCode::NotSupported,
            format!("'set' is not supported on '{}'", parsed),
        )),
    }
}

pub async fn mkdir(ctx: &FabContext, raw_path: &str, raw_params: &[String]) -> FabResult<Value> {
    let cwd = ctx.cwd().await;
    let parsed = FabPath::parse(raw_path, &cwd)?;
    let params = parse_kv_params(raw_params)?;

    match &parsed {
        FabPath::Workspace { name, ws_type } => {
            if *ws_type == WorkspaceType::Personal {
                return Err(FabError::new(
                    ErrorCode::NotSupported,
                    "Cannot create a Personal workspace.",
                ));
            }
            let mut body = json!({"displayName": name});
            if let Some(desc) = params.get("description") {
                body["description"] = desc.clone();
            }
            if let Some(cap) = params.get("capacityName").and_then(|v| v.as_str()) {
                if !cap.eq_ignore_ascii_case("none") {
                    let cap_obj = ctx
                        .resolve_virtual_workspace_item(VirtualWorkspaceType::Capacity, cap)
                        .await?;
                    body["capacityId"] = cap_obj["id"].clone();
                }
            } else if let Some(cap_id) = params.get("capacityId") {
                body["capacityId"] = cap_id.clone();
            }
            let resp = ctx.client.post_json("workspaces", body, true).await?;
            ctx.invalidate_cache().await;
            Ok(resp.body)
        }
        FabPath::Folder {
            workspace,
            ws_type,
            folders,
        } => {
            let ws = ctx.resolve_workspace(workspace, *ws_type).await?;
            let ws_id = str_field(&ws, "id")?;
            let folder_name = folders.last().ok_or_else(|| {
                FabError::new(ErrorCode::InvalidPath, "Folder name cannot be empty")
            })?;
            let mut body = json!({"displayName": folder_name});
            if folders.len() > 1 {
                let parent = ctx
                    .resolve_folder(&ws_id, &folders[..folders.len() - 1])
                    .await?;
                body["parentFolderId"] = parent["id"].clone();
            }
            let resp = ctx
                .client
                .post_json(&format!("workspaces/{}/folders", ws_id), body, false)
                .await?;
            Ok(resp.body)
        }
        FabPath::Item {
            workspace,
            ws_type,
            folders,
            name,
            item_type,
        } => {
            let ws = ctx.resolve_workspace(workspace, *ws_type).await?;
            let ws_id = str_field(&ws, "id")?;
            let mut body = json!({
                "displayName": name,
                "type": item_type.as_str(),
            });
            if !folders.is_empty() {
                let parent = ctx.resolve_folder(&ws_id, folders).await?;
                body["folderId"] = parent["id"].clone();
            }
            if let Some(desc) = params.get("description") {
                body["description"] = desc.clone();
            }
            // Item-specific creationPayload (e.g. Lakehouse enableSchemas)
            if *item_type == ItemType::Lakehouse && params.get("enableSchemas") == Some(&Value::Bool(true)) {
                body["creationPayload"] = json!({"enableSchemas": true});
            }
            let resp = ctx
                .client
                .post_json(&format!("workspaces/{}/items", ws_id), body, true)
                .await?;
            Ok(resp.body)
        }
        FabPath::OneLake { .. } => {
            onelake::mkdir(ctx, &parsed).await?;
            Ok(json!({"created": parsed.to_canonical()}))
        }
        FabPath::VirtualWorkspaceItem {
            container, name, ..
        } => match container {
            VirtualWorkspaceType::Domain => {
                let mut body = json!({"displayName": name});
                if let Some(desc) = params.get("description") {
                    body["description"] = desc.clone();
                }
                if let Some(parent) = params.get("parentDomainId") {
                    body["parentDomainId"] = parent.clone();
                }
                Ok(ctx.client.post_json("admin/domains", body, false).await?.body)
            }
            VirtualWorkspaceType::Connection => {
                let mut body = Value::Object(params);
                body["displayName"] = json!(name);
                Ok(ctx.client.post_json("connections", body, false).await?.body)
            }
            VirtualWorkspaceType::Gateway => {
                let mut body = Value::Object(params);
                body["displayName"] = json!(name);
                Ok(ctx.client.post_json("gateways", body, false).await?.body)
            }
            VirtualWorkspaceType::Capacity => {
                let cfg = ctx.config.read().await;
                let sub = params
                    .get("subscriptionId")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .or_else(|| cfg.get("default_az_subscription_id").ok().flatten())
                    .ok_or_else(|| {
                        FabError::new(
                            ErrorCode::InvalidInput,
                            "Creating a capacity requires subscriptionId (or config default_az_subscription_id).",
                        )
                    })?;
                let rg = params
                    .get("resourceGroupName")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .or_else(|| cfg.get("default_az_resource_group").ok().flatten())
                    .ok_or_else(|| {
                        FabError::new(
                            ErrorCode::InvalidInput,
                            "Creating a capacity requires resourceGroupName (or config default_az_resource_group).",
                        )
                    })?;
                let loc = params
                    .get("location")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .or_else(|| cfg.get("default_az_location").ok().flatten())
                    .unwrap_or_else(|| "eastus".to_string());
                let sku = params
                    .get("sku")
                    .and_then(|v| v.as_str())
                    .unwrap_or("F2")
                    .to_string();
                let admin = params
                    .get("admin")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .or_else(|| cfg.get("default_az_admin").ok().flatten())
                    .unwrap_or_default();
                drop(cfg);
                let arm_path = format!(
                    "subscriptions/{}/resourceGroups/{}/providers/Microsoft.Fabric/capacities/{}?api-version=2023-11-01",
                    sub, rg, name
                );
                let body = json!({
                    "location": loc,
                    "sku": {"name": sku, "tier": "Fabric"},
                    "properties": {"administration": {"members": [admin]}}
                });
                let resp = ctx
                    .client
                    .request(Audience::Azure, Method::PUT, &arm_path, None, Some(body), None, true)
                    .await?;
                Ok(resp.body)
            }
        },
        FabPath::VirtualItem {
            workspace,
            ws_type,
            container,
            name,
            ..
        } => {
            let ws = ctx.resolve_workspace(workspace, *ws_type).await?;
            let ws_id = str_field(&ws, "id")?;
            match container {
                VirtualItemContainerType::SparkPool => {
                    let mut body = Value::Object(params);
                    body["name"] = json!(name);
                    Ok(ctx
                        .client
                        .post_json(&format!("workspaces/{}/spark/pools", ws_id), body, false)
                        .await?
                        .body)
                }
                VirtualItemContainerType::ManagedIdentity => Ok(ctx
                    .client
                    .post_json(&format!("workspaces/{}/provisionIdentity", ws_id), json!({}), true)
                    .await?
                    .body),
                VirtualItemContainerType::ManagedPrivateEndpoint => {
                    let mut body = Value::Object(params);
                    body["name"] = json!(name);
                    Ok(ctx
                        .client
                        .post_json(
                            &format!("workspaces/{}/managedPrivateEndpoints", ws_id),
                            body,
                            true,
                        )
                        .await?
                        .body)
                }
                VirtualItemContainerType::ExternalDataShare => Err(FabError::new(
                    ErrorCode::NotSupported,
                    "Use `api` to create external data shares against a specific item ID.",
                )),
            }
        }
        _ => Err(FabError::new(
            ErrorCode::NotSupported,
            format!("'mkdir' is not supported on '{}'", parsed),
        )),
    }
}

pub async fn rm(ctx: &FabContext, raw_path: &str, _force: bool, hard: bool) -> FabResult<Value> {
    let cwd = ctx.cwd().await;
    let parsed = FabPath::parse(raw_path, &cwd)?;
    match &parsed {
        FabPath::Workspace { name, ws_type } => {
            let ws = ctx.resolve_workspace(name, *ws_type).await?;
            let ws_id = str_field(&ws, "id")?;
            ctx.client.delete(&format!("workspaces/{}", ws_id)).await?;
            ctx.invalidate_cache().await;
            Ok(json!({"deleted": parsed.to_canonical(), "hard": hard}))
        }
        FabPath::Folder {
            workspace,
            ws_type,
            folders,
        } => {
            let ws = ctx.resolve_workspace(workspace, *ws_type).await?;
            let ws_id = str_field(&ws, "id")?;
            let folder = ctx.resolve_folder(&ws_id, folders).await?;
            let fid = str_field(&folder, "id")?;
            ctx.client
                .delete(&format!("workspaces/{}/folders/{}", ws_id, fid))
                .await?;
            Ok(json!({"deleted": parsed.to_canonical()}))
        }
        FabPath::Item { .. } => {
            let (ws_id, item_id, _, _) = ctx.resolve_item_path(&parsed).await?;
            let ep = if hard {
                format!("workspaces/{}/items/{}?hardDelete=true", ws_id, item_id)
            } else {
                format!("workspaces/{}/items/{}", ws_id, item_id)
            };
            ctx.client.delete(&ep).await?;
            Ok(json!({"deleted": parsed.to_canonical(), "hard": hard}))
        }
        FabPath::OneLake { .. } => {
            onelake::rm(ctx, &parsed).await?;
            Ok(json!({"deleted": parsed.to_canonical()}))
        }
        FabPath::VirtualWorkspaceItem {
            container, name, ..
        } => {
            let obj = ctx.resolve_virtual_workspace_item(*container, name).await?;
            let id = str_field(&obj, "id")?;
            let ep = match container {
                VirtualWorkspaceType::Connection => format!("connections/{}", id),
                VirtualWorkspaceType::Gateway => format!("gateways/{}", id),
                VirtualWorkspaceType::Domain => format!("admin/domains/{}", id),
                VirtualWorkspaceType::Capacity => {
                    return Err(FabError::new(
                        ErrorCode::NotSupported,
                        "Deleting a capacity requires Azure ARM subscription/resourceGroup (`api -A azure -X delete ...`).",
                    ));
                }
            };
            ctx.client.delete(&ep).await?;
            Ok(json!({"deleted": parsed.to_canonical()}))
        }
        FabPath::VirtualItem {
            workspace,
            ws_type,
            container,
            name,
            ..
        } => {
            let ws = ctx.resolve_workspace(workspace, *ws_type).await?;
            let ws_id = str_field(&ws, "id")?;
            match container {
                VirtualItemContainerType::ManagedIdentity => {
                    ctx.client
                        .post_json(&format!("workspaces/{}/deprovisionIdentity", ws_id), json!({}), true)
                        .await?;
                }
                VirtualItemContainerType::SparkPool | VirtualItemContainerType::ManagedPrivateEndpoint => {
                    let items = ctx.list_virtual_item_container(&ws_id, *container).await?;
                    let found = items
                        .into_iter()
                        .find(|v| {
                            v.get("name")
                                .or_else(|| v.get("id"))
                                .and_then(|s| s.as_str())
                                .map(|s| s.eq_ignore_ascii_case(name))
                                .unwrap_or(false)
                        })
                        .ok_or_else(|| FabError::new(ErrorCode::NotFound, format!("'{}' not found", parsed)))?;
                    let id = str_field(&found, "id")?;
                    let ep = match container {
                        VirtualItemContainerType::SparkPool => format!("workspaces/{}/spark/pools/{}", ws_id, id),
                        _ => format!("workspaces/{}/managedPrivateEndpoints/{}", ws_id, id),
                    };
                    ctx.client.delete(&ep).await?;
                }
                VirtualItemContainerType::ExternalDataShare => {
                    return Err(FabError::new(
                        ErrorCode::NotSupported,
                        "Revoke external data shares via `api -X post workspaces/{ws}/items/{item}/externalDataShares/{id}/revoke`.",
                    ));
                }
            }
            Ok(json!({"deleted": parsed.to_canonical()}))
        }
        _ => Err(FabError::new(
            ErrorCode::NotSupported,
            format!("'rm' is not supported on '{}'", parsed),
        )),
    }
}

pub async fn cp(
    ctx: &FabContext,
    from_raw: &str,
    to_raw: &str,
    force: bool,
    recursive: bool,
    block_on_collision: bool,
) -> FabResult<Value> {
    let cwd = ctx.cwd().await;
    let from_local = is_local_path(from_raw);
    let to_local = is_local_path(to_raw);

    if from_local && !to_local {
        let dest = FabPath::parse(to_raw, &cwd)?;
        return onelake::cp_local_to_onelake(ctx, Path::new(from_raw), &dest, recursive).await;
    }
    if !from_local && to_local {
        let src = FabPath::parse(from_raw, &cwd)?;
        return onelake::cp_onelake_to_local(ctx, &src, Path::new(to_raw), recursive, force).await;
    }

    let src = FabPath::parse(from_raw, &cwd)?;
    let dst = FabPath::parse(to_raw, &cwd)?;

    match (&src, &dst) {
        (FabPath::OneLake { .. }, FabPath::OneLake { .. }) => {
            onelake::cp_onelake_to_onelake(ctx, &src, &dst, recursive).await
        }
        (FabPath::Item { .. }, FabPath::Item { workspace, ws_type, folders, name, item_type }) => {
            let (src_ws, src_id, src_type, src_obj) = ctx.resolve_item_path(&src).await?;
            if src_type != *item_type {
                return Err(FabError::new(
                    ErrorCode::InvalidPath,
                    format!("Source type '{}' does not match destination type '{}'.", src_type, item_type),
                ));
            }
            let def_resp = ctx
                .client
                .post_json(
                    &format!("workspaces/{}/items/{}/getDefinition", src_ws, src_id),
                    json!({}),
                    true,
                )
                .await?;
            let dst_ws_obj = ctx.resolve_workspace(workspace, *ws_type).await?;
            let dst_ws_id = str_field(&dst_ws_obj, "id")?;

            let existing = ctx.resolve_item(&dst_ws_id, folders, name, *item_type).await.ok();
            if existing.is_some() && (block_on_collision || !force) {
                return Err(FabError::new(
                    ErrorCode::AlreadyExists,
                    format!("Destination '{}' already exists. Pass -f/--force to overwrite.", dst),
                ));
            }

            if let Some(ex) = existing {
                let ex_id = str_field(&ex, "id")?;
                let resp = ctx
                    .client
                    .post_json(
                        &format!("workspaces/{}/items/{}/updateDefinition", dst_ws_id, ex_id),
                        def_resp.body,
                        true,
                    )
                    .await?;
                Ok(resp.body)
            } else {
                let mut body = json!({
                    "displayName": name,
                    "type": item_type.as_str(),
                    "description": src_obj.get("description").and_then(|s| s.as_str()).unwrap_or(""),
                });
                if let Some(def) = def_resp.body.get("definition") {
                    body["definition"] = def.clone();
                }
                if !folders.is_empty() {
                    let f = ctx.resolve_folder(&dst_ws_id, folders).await?;
                    body["folderId"] = f["id"].clone();
                }
                let resp = ctx
                    .client
                    .post_json(&format!("workspaces/{}/items", dst_ws_id), body, true)
                    .await?;
                Ok(resp.body)
            }
        }
        _ => Err(FabError::new(
            ErrorCode::NotSupported,
            format!("'cp' from '{}' to '{}' is not supported.", src, dst),
        )),
    }
}

pub async fn mv(
    ctx: &FabContext,
    from_raw: &str,
    to_raw: &str,
    force: bool,
    recursive: bool,
) -> FabResult<Value> {
    let cwd = ctx.cwd().await;
    let src = FabPath::parse(from_raw, &cwd)?;
    let dst = FabPath::parse(to_raw, &cwd)?;

    match (&src, &dst) {
        (
            FabPath::Folder {
                workspace: sw,
                ws_type: st,
                folders: sf,
            },
            FabPath::Folder {
                workspace: dw,
                ws_type: dt,
                folders: df,
            },
        ) if sw.eq_ignore_ascii_case(dw) && st == dt => {
            let ws = ctx.resolve_workspace(sw, *st).await?;
            let ws_id = str_field(&ws, "id")?;
            let src_f = ctx.resolve_folder(&ws_id, sf).await?;
            let src_fid = str_field(&src_f, "id")?;
            let target_parent = if df.len() > 1 {
                let pf = ctx.resolve_folder(&ws_id, &df[..df.len() - 1]).await?;
                Some(str_field(&pf, "id")?)
            } else {
                None
            };
            let mut body = json!({});
            if let Some(pid) = target_parent {
                body["targetFolderId"] = json!(pid);
            }
            let resp = ctx
                .client
                .post_json(
                    &format!("workspaces/{}/folders/{}/move", ws_id, src_fid),
                    body,
                    false,
                )
                .await?;
            Ok(resp.body)
        }
        (FabPath::OneLake { .. }, FabPath::OneLake { .. }) => {
            let copied = onelake::cp_onelake_to_onelake(ctx, &src, &dst, recursive).await?;
            onelake::rm(ctx, &src).await?;
            Ok(json!({"moved": copied, "from": src.to_canonical(), "to": dst.to_canonical()}))
        }
        (FabPath::Item { .. }, FabPath::Item { .. }) => {
            let copied = cp(ctx, from_raw, to_raw, force, recursive, false).await?;
            rm(ctx, from_raw, true, false).await?;
            Ok(json!({"moved": copied, "from": src.to_canonical(), "to": dst.to_canonical()}))
        }
        _ => Err(FabError::new(
            ErrorCode::NotSupported,
            format!("'mv' from '{}' to '{}' is not supported.", src, dst),
        )),
    }
}

/// Create a OneLake shortcut (`ln`).
pub async fn ln(
    ctx: &FabContext,
    raw_path: &str,
    shortcut_type: &str,
    target_path: Option<&str>,
    raw_input: Option<&str>,
    force: bool,
) -> FabResult<Value> {
    let cwd = ctx.cwd().await;
    let parsed = FabPath::parse(raw_path, &cwd)?;
    let (ws_id, item_id, _, _) = ctx.resolve_item_path(&parsed).await?;
    let FabPath::OneLake { subpath, .. } = parsed else {
        return Err(FabError::new(
            ErrorCode::InvalidPath,
            "Shortcut path must be inside an item's Files/ or Tables/ directory.",
        ));
    };
    if subpath.len() < 2 {
        return Err(FabError::new(
            ErrorCode::InvalidPath,
            "Shortcut path must include folder and shortcut name (e.g. .../Files/my_shortcut).",
        ));
    }
    let sc_name = subpath.last().unwrap().clone();
    let sc_dir = subpath[..subpath.len() - 1].join("/");

    let target_obj = if let Some(inp) = raw_input {
        load_json_input(inp)?
    } else if shortcut_type.eq_ignore_ascii_case("oneLake") {
        let tgt_raw = target_path.ok_or_else(|| {
            FabError::new(
                ErrorCode::InvalidInput,
                "OneLake shortcut requires --target <fabric-path> or -i <json>.",
            )
        })?;
        let tgt_parsed = FabPath::parse(tgt_raw, &cwd)?;
        let (t_ws, t_item, _, _) = ctx.resolve_item_path(&tgt_parsed).await?;
        let t_sub = match tgt_parsed {
            FabPath::OneLake { subpath, .. } => subpath.join("/"),
            _ => "Files".to_string(),
        };
        json!({
            "oneLake": {
                "workspaceId": t_ws,
                "itemId": t_item,
                "path": t_sub
            }
        })
    } else {
        return Err(FabError::new(
            ErrorCode::InvalidInput,
            format!("Shortcut type '{}' requires -i/--input <json target config>.", shortcut_type),
        ));
    };

    let policy = if force { "CreateOrOverwrite" } else { "Abort" };
    let body = json!({
        "path": sc_dir,
        "name": sc_name,
        "target": target_obj
    });
    let resp = ctx
        .client
        .post_json(
            &format!(
                "workspaces/{}/items/{}/shortcuts?shortcutConflictPolicy={}",
                ws_id, item_id, policy
            ),
            body,
            false,
        )
        .await?;
    Ok(resp.body)
}

/// Export an item (or all items in a workspace with `-a`) to local disk.
pub async fn export(
    ctx: &FabContext,
    raw_path: &str,
    output_dir: &Path,
    all: bool,
    format: Option<&str>,
    force: bool,
) -> FabResult<Value> {
    let cwd = ctx.cwd().await;
    let parsed = FabPath::parse(raw_path, &cwd)?;

    match &parsed {
        FabPath::Item { name, item_type, .. } => {
            let (ws_id, item_id, _, _) = ctx.resolve_item_path(&parsed).await?;
            let safe_name = onelake::sanitize_single_filename(name)?;
            let item_dir = output_dir.join(format!("{}.{}", safe_name, item_type));
            export_single_item(ctx, &ws_id, &item_id, *item_type, &item_dir, format, force).await
        }
        FabPath::Workspace { name, ws_type } if all => {
            let ws = ctx.resolve_workspace(name, *ws_type).await?;
            let ws_id = str_field(&ws, "id")?;
            let items = ctx
                .client
                .get_paginated(Audience::Fabric, &format!("workspaces/{}/items", ws_id), None)
                .await?;
            let out_root = output_dir.to_path_buf();
            let fmt_owned = format.map(|s| s.to_string());
            let exported: Vec<Value> = stream::iter(items)
                .map(|it| {
                    let ws_id = ws_id.clone();
                    let out_root = out_root.clone();
                    let fmt_owned = fmt_owned.clone();
                    async move {
                        let iid = it.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        let disp = it.get("displayName").and_then(|v| v.as_str()).unwrap_or("item").to_string();
                        let tstr = it.get("type").and_then(|v| v.as_str()).unwrap_or("");
                        let Ok(itype) = ItemType::from_str_ci(tstr) else {
                            return json!({"item": disp, "status": "skipped", "reason": "unknown type"});
                        };
                        let Ok(safe_disp) = onelake::sanitize_single_filename(&disp) else {
                            return json!({"item": disp, "status": "skipped", "reason": "unsafe item displayName"});
                        };
                        let dir = out_root.join(format!("{}.{}", safe_disp, itype));
                        match export_single_item(ctx, &ws_id, &iid, itype, &dir, fmt_owned.as_deref(), force).await {
                            Ok(v) => v,
                            Err(e) => json!({"item": format!("{}.{}", safe_disp, itype), "status": "skipped", "reason": e.message}),
                        }
                    }
                })
                .buffer_unordered(4)
                .collect()
                .await;
            Ok(json!({"exported": exported}))
        }
        _ => Err(FabError::new(
            ErrorCode::InvalidOperation,
            "Pass an item path, or a workspace path with -a/--all to export all items.",
        )),
    }
}

async fn export_single_item(
    ctx: &FabContext,
    ws_id: &str,
    item_id: &str,
    item_type: ItemType,
    item_dir: &Path,
    requested_format: Option<&str>,
    force: bool,
) -> FabResult<Value> {
    if item_dir.exists() && !force {
        return Err(FabError::new(
            ErrorCode::AlreadyExists,
            format!("Output directory '{}' already exists. Pass -f/--force to overwrite.", item_dir.display()),
        ));
    }
    let resolved_fmt = item_type.resolve_definition_format(requested_format);
    let ep = match resolved_fmt {
        Some(ref f) => {
            let encoded: String = url::form_urlencoded::byte_serialize(f.as_bytes()).collect();
            format!("workspaces/{}/items/{}/getDefinition?format={}", ws_id, item_id, encoded)
        }
        None => format!("workspaces/{}/items/{}/getDefinition", ws_id, item_id),
    };
    let resp = ctx.client.post_json(&ep, json!({}), true).await?;
    let parts = resp
        .body
        .pointer("/definition/parts")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            FabError::new(
                ErrorCode::InvalidDefinitionPayload,
                "getDefinition response did not contain definition.parts.",
            )
        })?;

    tokio::fs::create_dir_all(item_dir).await.map_err(|e| {
        FabError::new(ErrorCode::UnexpectedError, e.to_string())
    })?;

    let mut written = 0usize;
    for part in parts {
        let rel = part.get("path").and_then(|v| v.as_str()).unwrap_or("");
        let payload = part.get("payload").and_then(|v| v.as_str()).unwrap_or("");
        let safe_rel = onelake::sanitize_relative_path(rel)?;
        let full = item_dir.join(safe_rel);
        onelake::ensure_safe_write_target(&full, true).await?;
        if let Some(parent) = full.parent() {
            tokio::fs::create_dir_all(parent).await.ok();
        }
        let decoded = B64.decode(payload).map_err(|e| {
            FabError::new(ErrorCode::InvalidDefinitionPayload, format!("Base64 decode error for '{}': {}", rel, e))
        })?;
        tokio::fs::write(&full, &decoded).await.map_err(|e| {
            FabError::new(ErrorCode::UnexpectedError, e.to_string())
        })?;
        written += 1;
    }

    Ok(json!({
        "item": item_dir.file_name().and_then(|s| s.to_str()).unwrap_or(""),
        "files_written": written,
        "output": item_dir.display().to_string()
    }))
}

/// Bulk-export a workspace or folder while preserving folder hierarchy (`v1.9.0` `bulk-export`).
pub async fn bulk_export(
    ctx: &FabContext,
    raw_path: &str,
    output_dir: &Path,
    recursive: bool,
    force: bool,
) -> FabResult<Value> {
    let cwd = ctx.cwd().await;
    let parsed = FabPath::parse(raw_path, &cwd)?;
    let (ws_id, filter_folder_id) = match &parsed {
        FabPath::Workspace { name, ws_type } => {
            let ws = ctx.resolve_workspace(name, *ws_type).await?;
            (str_field(&ws, "id")?, None)
        }
        FabPath::Folder {
            workspace,
            ws_type,
            folders,
        } => {
            let ws = ctx.resolve_workspace(workspace, *ws_type).await?;
            let ws_id = str_field(&ws, "id")?;
            let f = ctx.resolve_folder(&ws_id, folders).await?;
            (ws_id, Some(str_field(&f, "id")?))
        }
        _ => {
            return Err(FabError::new(
                ErrorCode::InvalidPath,
                "bulk-export requires a Workspace or Folder path.",
            ));
        }
    };

    let folder_map = ctx.folder_id_map(&ws_id).await?;
    let items = ctx
        .client
        .get_paginated(Audience::Fabric, &format!("workspaces/{}/items", ws_id), None)
        .await?;

    let mut target_items = Vec::new();
    for it in items {
        let fid = it.get("folderId").and_then(|v| v.as_str());
        let include = match (&filter_folder_id, recursive) {
            (None, true) => true,
            (None, false) => fid.is_none(),
            (Some(want), false) => fid == Some(want.as_str()),
            (Some(want), true) => is_descendant_folder(fid, want, &folder_map),
        };
        if include {
            target_items.push(it);
        }
    }

    let mut results = Vec::new();
    for it in target_items {
        let iid = it.get("id").and_then(|v| v.as_str()).unwrap_or("");
        let disp = it.get("displayName").and_then(|v| v.as_str()).unwrap_or("item");
        let tstr = it.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let Ok(itype) = ItemType::from_str_ci(tstr) else {
            continue;
        };
        let Ok(safe_disp) = onelake::sanitize_single_filename(disp) else {
            results.push(json!({"item": disp, "status": "skipped", "reason": "unsafe displayName"}));
            continue;
        };
        let mut rel_dir = output_dir.to_path_buf();
        let mut safe_chain = true;
        for seg in folder_chain(it.get("folderId").and_then(|v| v.as_str()), &folder_map) {
            match onelake::sanitize_single_filename(&seg) {
                Ok(clean) => rel_dir.push(clean),
                Err(_) => {
                    safe_chain = false;
                    break;
                }
            }
        }
        if !safe_chain {
            results.push(json!({"item": safe_disp, "status": "skipped", "reason": "unsafe folder displayName"}));
            continue;
        }
        rel_dir.push(format!("{}.{}", safe_disp, itype));
        match export_single_item(ctx, &ws_id, iid, itype, &rel_dir, None, force).await {
            Ok(v) => results.push(v),
            Err(e) => results.push(json!({"item": format!("{}.{}", safe_disp, itype), "status": "skipped", "reason": e.message})),
        }
    }
    Ok(json!({"bulk_exported": results.len(), "items": results}))
}

fn folder_chain(folder_id: Option<&str>, map: &HashMap<String, Value>) -> Vec<String> {
    let mut chain = Vec::new();
    let mut cur = folder_id.map(|s| s.to_string());
    let mut guard = 0usize;
    while let Some(id) = cur {
        guard += 1;
        if guard > 64 {
            break;
        }
        let Some(f) = map.get(&id) else {
            break;
        };
        if let Some(name) = f.get("displayName").and_then(|v| v.as_str()) {
            chain.push(name.to_string());
        }
        cur = f
            .get("parentFolderId")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
    }
    chain.reverse();
    chain
}

fn is_descendant_folder(
    candidate: Option<&str>,
    ancestor: &str,
    map: &HashMap<String, Value>,
) -> bool {
    let mut cur = candidate.map(|s| s.to_string());
    let mut guard = 0usize;
    while let Some(id) = cur {
        if id == ancestor {
            return true;
        }
        guard += 1;
        if guard > 64 {
            break;
        }
        cur = map
            .get(&id)
            .and_then(|f| f.get("parentFolderId"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
    }
    false
}

/// Import a local item definition folder (PBIP/TMDL/Notebook/Pipeline/etc.) into Fabric.
pub async fn import(
    ctx: &FabContext,
    raw_path: &str,
    input_path: &Path,
    format: Option<&str>,
    force: bool,
) -> FabResult<Value> {
    let input_meta = tokio::fs::symlink_metadata(input_path).await.map_err(|_| {
        FabError::new(
            ErrorCode::NotFound,
            format!("Input path '{}' does not exist.", input_path.display()),
        )
    })?;
    if input_meta.file_type().is_symlink() {
        return Err(FabError::new(
            ErrorCode::InvalidInput,
            format!("Refusing symlink input '{}'.", input_path.display()),
        ));
    }
    let cwd = ctx.cwd().await;
    let parsed = FabPath::parse(raw_path, &cwd)?;
    let FabPath::Item {
        workspace,
        ws_type,
        folders,
        name,
        item_type,
    } = parsed
    else {
        return Err(FabError::new(
            ErrorCode::InvalidPath,
            format!("import requires a Fabric Item path (e.g. /MyWs.Workspace/MyReport.Report), got '{}'", raw_path),
        ));
    };

    let ws = ctx.resolve_workspace(&workspace, ws_type).await?;
    let ws_id = str_field(&ws, "id")?;

    let mut parts = Vec::new();
    let mut has_platform = false;
    if input_meta.is_file() {
        let bytes = tokio::fs::read(input_path).await.map_err(|e| {
            FabError::new(ErrorCode::UnexpectedError, e.to_string())
        })?;
        let fname = input_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("content");
        if fname.eq_ignore_ascii_case(".platform") {
            has_platform = true;
        }
        parts.push(json!({
            "path": fname,
            "payload": B64.encode(bytes),
            "payloadType": "InlineBase64"
        }));
    } else {
        for entry in WalkDir::new(input_path).follow_links(false) {
            let entry = entry.map_err(|e| FabError::new(ErrorCode::UnexpectedError, e.to_string()))?;
            if entry.file_type().is_symlink() {
                return Err(FabError::new(
                    ErrorCode::InvalidInput,
                    format!("Refusing symlink '{}' inside import directory.", entry.path().display()),
                ));
            }
            if entry.file_type().is_file() {
                let rel = entry
                    .path()
                    .strip_prefix(input_path)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                if rel.starts_with(".git/") || rel.ends_with(".DS_Store") {
                    continue;
                }
                if rel.eq_ignore_ascii_case(".platform") {
                    has_platform = true;
                }
                let bytes = tokio::fs::read(entry.path()).await.map_err(|e| {
                    FabError::new(ErrorCode::UnexpectedError, e.to_string())
                })?;
                parts.push(json!({
                    "path": rel,
                    "payload": B64.encode(bytes),
                    "payloadType": "InlineBase64"
                }));
            }
        }
    }

    let mut definition = json!({ "parts": parts });
    if let Some(fmt) = item_type.resolve_definition_format(format) {
        definition["format"] = json!(fmt);
    }

    let existing = ctx.resolve_item(&ws_id, &folders, &name, item_type).await.ok();
    if let Some(ex) = existing {
        if !force {
            return Err(FabError::new(
                ErrorCode::AlreadyExists,
                format!("Item '{}.{}' already exists. Pass -f/--force to update it.", name, item_type),
            ));
        }
        let ex_id = str_field(&ex, "id")?;
        let ep = if has_platform {
            format!("workspaces/{}/items/{}/updateDefinition?updateMetadata=True", ws_id, ex_id)
        } else {
            format!("workspaces/{}/items/{}/updateDefinition", ws_id, ex_id)
        };
        let resp = ctx
            .client
            .post_json(&ep, json!({ "definition": definition }), true)
            .await?;
        Ok(json!({"action": "updated", "id": ex_id, "name": name, "type": item_type.as_str(), "response": resp.body}))
    } else {
        let mut body = json!({
            "displayName": name,
            "type": item_type.as_str(),
            "definition": definition,
        });
        if !folders.is_empty() {
            let f = ctx.resolve_folder(&ws_id, &folders).await?;
            body["folderId"] = f["id"].clone();
        }
        let resp = ctx
            .client
            .post_json(&format!("workspaces/{}/items", ws_id), body, true)
            .await?;
        Ok(json!({"action": "created", "name": name, "type": item_type.as_str(), "response": resp.body}))
    }
}

/// Deploy items using a YAML/JSON deployment configuration file (`deploy --config`).
pub async fn deploy(
    ctx: &FabContext,
    config_path: &Path,
    target_env: &str,
    raw_params: &[String],
    force: bool,
    _bulk_publish: bool,
) -> FabResult<Value> {
    let raw = tokio::fs::read_to_string(config_path).await.map_err(|e| {
        FabError::new(
            ErrorCode::DeploymentFailed,
            format!("Failed reading deploy config '{}': {}", config_path.display(), e),
        )
    })?;
    let cfg: Value = serde_yaml::from_str(&raw).map_err(|e| {
        FabError::new(
            ErrorCode::DeploymentFailed,
            format!("Failed parsing deploy YAML/JSON '{}': {}", config_path.display(), e),
        )
    })?;
    let cli_params = parse_kv_params(raw_params)?;
    let env_section = cfg
        .get("environments")
        .and_then(|e| e.get(target_env))
        .or_else(|| cfg.get("core"));

    let workspace_id_or_name = cli_params
        .get("workspace")
        .and_then(|v| v.as_str())
        .or_else(|| env_section.and_then(|e| e.get("workspace")).and_then(|v| v.as_str()))
        .or_else(|| cfg.get("workspace").and_then(|v| v.as_str()))
        .ok_or_else(|| {
            FabError::new(
                ErrorCode::DeploymentFailed,
                "Deploy config missing 'workspace' (or pass -P workspace=<Name.Workspace>).",
            )
        })?;

    let repo_dir = env_section
        .and_then(|e| e.get("repository_directory"))
        .and_then(|v| v.as_str())
        .or_else(|| cfg.get("repository_directory").and_then(|v| v.as_str()))
        .unwrap_or(".");
    let cfg_parent = config_path.parent().unwrap_or_else(|| Path::new("."));
    let base_dir = if repo_dir == "." || repo_dir.is_empty() {
        cfg_parent.to_path_buf()
    } else {
        cfg_parent.join(onelake::sanitize_relative_path(repo_dir)?)
    };

    let clean_ws = onelake::sanitize_single_filename(workspace_id_or_name.trim_start_matches('/'))?;
    let ws_prefix = if clean_ws.ends_with(".Workspace") {
        format!("/{}", clean_ws)
    } else {
        format!("/{}.Workspace", clean_ws)
    };

    let mut deployed = Vec::new();
    for entry in WalkDir::new(&base_dir).max_depth(3).follow_links(false) {
        let Ok(e) = entry else { continue };
        if !e.file_type().is_dir() {
            continue;
        }
        let Some(fname) = e.file_name().to_str() else { continue };
        if let Some((item_name, ext)) = fname.rsplit_once('.') {
            if let Ok(itype) = ItemType::from_str_ci(ext) {
                let target_fabric_path = format!("{}/{}.{}", ws_prefix, item_name, itype);
                let res = import(ctx, &target_fabric_path, e.path(), None, force).await?;
                deployed.push(res);
            }
        }
    }
    Ok(json!({
        "environment": target_env,
        "workspace": ws_prefix,
        "deployed_count": deployed.len(),
        "items": deployed
    }))
}

/// Open a workspace or item in the Fabric / Power BI web portal.
pub async fn open_in_browser(ctx: &FabContext, raw_path: &str) -> FabResult<String> {
    let cwd = ctx.cwd().await;
    let parsed = FabPath::parse(raw_path, &cwd)?;
    let exp = ctx
        .config
        .read()
        .await
        .get("default_open_experience")
        .ok()
        .flatten()
        .unwrap_or_else(|| "fabric".to_string());
    let exp_param = if exp.eq_ignore_ascii_case("powerbi") {
        "power-bi"
    } else {
        "fabric-developer"
    };

    let url = match &parsed {
        FabPath::Workspace { name, ws_type } => {
            let ws = ctx.resolve_workspace(name, *ws_type).await?;
            let ws_id = str_field(&ws, "id")?;
            format!("https://app.fabric.microsoft.com/groups/{}/list?experience={}", ws_id, exp_param)
        }
        FabPath::Item { .. } => {
            let (ws_id, item_id, item_type, _) = ctx.resolve_item_path(&parsed).await?;
            format!(
                "https://app.fabric.microsoft.com/groups/{}/{}/{}?experience={}",
                ws_id,
                item_type.portal_uri(),
                item_id,
                exp_param
            )
        }
        _ => {
            return Err(FabError::new(
                ErrorCode::NotSupported,
                format!("'open' requires a Workspace or Item path, got '{}'", parsed),
            ));
        }
    };
    platform::open_https_url(&url, Some("app.fabric.microsoft.com"))?;
    Ok(url)
}

pub async fn start_or_stop(ctx: &FabContext, raw_path: &str, start: bool) -> FabResult<Value> {
    let cwd = ctx.cwd().await;
    let parsed = FabPath::parse(raw_path, &cwd)?;
    match &parsed {
        FabPath::Item {
            item_type: ItemType::MirroredDatabase,
            ..
        } => {
            let (ws_id, item_id, _, _) = ctx.resolve_item_path(&parsed).await?;
            let action = if start { "startMirroring" } else { "stopMirroring" };
            let resp = ctx
                .client
                .post_json(
                    &format!("workspaces/{}/mirroredDatabases/{}/{}", ws_id, item_id, action),
                    json!({}),
                    true,
                )
                .await?;
            Ok(resp.body)
        }
        FabPath::VirtualWorkspaceItem {
            container: VirtualWorkspaceType::Capacity,
            name,
            ..
        } => {
            let cfg = ctx.config.read().await;
            let sub = cfg.get("default_az_subscription_id").ok().flatten().ok_or_else(|| {
                FabError::new(
                    ErrorCode::InvalidInput,
                    "Starting/stopping a capacity requires `default_az_subscription_id` and `default_az_resource_group`.",
                )
            })?;
            let rg = cfg.get("default_az_resource_group").ok().flatten().ok_or_else(|| {
                FabError::new(
                    ErrorCode::InvalidInput,
                    "Starting/stopping a capacity requires `default_az_resource_group`.",
                )
            })?;
            drop(cfg);
            let action = if start { "resume" } else { "suspend" };
            let arm_path = format!(
                "subscriptions/{}/resourceGroups/{}/providers/Microsoft.Fabric/capacities/{}/{}?api-version=2023-11-01",
                sub, rg, name, action
            );
            let resp = ctx
                .client
                .request(Audience::Azure, Method::POST, &arm_path, None, Some(json!({})), None, true)
                .await?;
            Ok(resp.body)
        }
        _ => Err(FabError::new(
            ErrorCode::NotSupported,
            format!(
                "'{}' is supported on Capacities and MirroredDatabases (got '{}').",
                if start { "start" } else { "stop" },
                parsed
            ),
        )),
    }
}

pub async fn assign_or_unassign(
    ctx: &FabContext,
    raw_resource_path: &str,
    raw_workspace_path: &str,
    assign: bool,
) -> FabResult<Value> {
    let cwd = ctx.cwd().await;
    let res_path = FabPath::parse(raw_resource_path, &cwd)?;
    let ws_path = FabPath::parse(raw_workspace_path, &cwd)?;
    let FabPath::Workspace { name: ws_name, ws_type } = ws_path else {
        return Err(FabError::new(
            ErrorCode::InvalidPath,
            format!("-W/--workspace must be a workspace path, got '{}'", raw_workspace_path),
        ));
    };
    let ws = ctx.resolve_workspace(&ws_name, ws_type).await?;
    let ws_id = str_field(&ws, "id")?;

    match res_path {
        FabPath::VirtualWorkspaceItem {
            container: VirtualWorkspaceType::Capacity,
            name,
            ..
        } => {
            if assign {
                let cap = ctx
                    .resolve_virtual_workspace_item(VirtualWorkspaceType::Capacity, &name)
                    .await?;
                let cap_id = str_field(&cap, "id")?;
                let resp = ctx
                    .client
                    .post_json(
                        &format!("workspaces/{}/assignToCapacity", ws_id),
                        json!({"capacityId": cap_id}),
                        true,
                    )
                    .await?;
                Ok(resp.body)
            } else {
                let resp = ctx
                    .client
                    .post_json(&format!("workspaces/{}/unassignFromCapacity", ws_id), json!({}), true)
                    .await?;
                Ok(resp.body)
            }
        }
        FabPath::VirtualWorkspaceItem {
            container: VirtualWorkspaceType::Domain,
            name,
            ..
        } => {
            let dom = ctx
                .resolve_virtual_workspace_item(VirtualWorkspaceType::Domain, &name)
                .await?;
            let dom_id = str_field(&dom, "id")?;
            let action = if assign {
                "assignWorkspaces"
            } else {
                "unassignWorkspaces"
            };
            let resp = ctx
                .client
                .post_json(
                    &format!("admin/domains/{}/{}", dom_id, action),
                    json!({"workspacesIds": [ws_id]}),
                    false,
                )
                .await?;
            Ok(resp.body)
        }
        _ => Err(FabError::new(
            ErrorCode::NotSupported,
            format!("assign/unassign is supported for Capacities and Domains (got '{}').", res_path),
        )),
    }
}

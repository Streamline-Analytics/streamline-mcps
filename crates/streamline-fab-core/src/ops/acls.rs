//! Access Control List (`acl`) commands matching `microsoft/fabric-cli` `v1.9.0`:
//! `acl ls`, `acl get`, `acl set`, `acl rm` across Workspaces, Items, Gateways, Connections, OneLake.

use crate::auth::Audience;
use crate::error::{ErrorCode, FabError, FabResult};
use crate::ops::{str_field, FabContext};
use crate::path::FabPath;
use crate::query::apply_jmespath;
use crate::types::VirtualWorkspaceType;
use serde_json::{json, Value};
use std::path::Path;

pub async fn ls(ctx: &FabContext, raw_path: &str, query: Option<&str>) -> FabResult<Value> {
    let cwd = ctx.cwd().await;
    let parsed = FabPath::parse(raw_path, &cwd)?;
    let list = match &parsed {
        FabPath::Workspace { name, ws_type } => {
            let ws = ctx.resolve_workspace(name, *ws_type).await?;
            let ws_id = str_field(&ws, "id")?;
            ctx.client
                .get_paginated(Audience::Fabric, &format!("workspaces/{}/roleAssignments", ws_id), None)
                .await?
        }
        FabPath::Item { .. } => {
            let (ws_id, item_id, _, _) = ctx.resolve_item_path(&parsed).await?;
            ctx.client
                .get_paginated(
                    Audience::Fabric,
                    &format!("admin/workspaces/{}/items/{}/users", ws_id, item_id),
                    None,
                )
                .await?
        }
        FabPath::OneLake { .. } => {
            let (ws_id, item_id, _, _) = ctx.resolve_item_path(&parsed).await?;
            ctx.client
                .get_paginated(
                    Audience::Fabric,
                    &format!("workspaces/{}/items/{}/dataAccessRoles", ws_id, item_id),
                    None,
                )
                .await?
        }
        FabPath::VirtualWorkspaceItem { container, name, .. } => {
            let obj = ctx.resolve_virtual_workspace_item(*container, name).await?;
            let id = str_field(&obj, "id")?;
            let ep = match container {
                VirtualWorkspaceType::Connection => format!("connections/{}/roleAssignments", id),
                VirtualWorkspaceType::Gateway => format!("gateways/{}/roleAssignments", id),
                _ => {
                    return Err(FabError::new(
                        ErrorCode::NotSupported,
                        format!("ACLs are not supported on '{}'.", parsed),
                    ));
                }
            };
            ctx.client.get_paginated(Audience::Fabric, &ep, None).await?
        }
        _ => {
            return Err(FabError::new(
                ErrorCode::NotSupported,
                format!("ACLs are not supported on '{}'.", parsed),
            ));
        }
    };

    let val = Value::Array(list);
    if let Some(q) = query {
        return apply_jmespath(&val, q);
    }
    Ok(val)
}

pub async fn get(
    ctx: &FabContext,
    raw_path: &str,
    query: Option<&str>,
    output: Option<&Path>,
    force: bool,
) -> FabResult<Value> {
    let val = ls(ctx, raw_path, query).await?;
    if let Some(out) = output {
        crate::ops::onelake::ensure_safe_write_target(out, force).await?;
        if let Some(parent) = out.parent() {
            tokio::fs::create_dir_all(parent).await.ok();
        }
        let s = serde_json::to_string_pretty(&val)
            .map_err(|e| FabError::new(ErrorCode::InvalidJson, e.to_string()))?;
        tokio::fs::write(out, s)
            .await
            .map_err(|e| FabError::new(ErrorCode::UnexpectedError, e.to_string()))?;
    }
    Ok(val)
}

pub async fn set(
    ctx: &FabContext,
    raw_path: &str,
    identity: &str,
    role: &str,
) -> FabResult<Value> {
    let cwd = ctx.cwd().await;
    let parsed = FabPath::parse(raw_path, &cwd)?;
    let (base_ep, body) = match &parsed {
        FabPath::Workspace { name, ws_type } => {
            let ws = ctx.resolve_workspace(name, *ws_type).await?;
            let ws_id = str_field(&ws, "id")?;
            (
                format!("workspaces/{}/roleAssignments", ws_id),
                json!({
                    "principal": { "id": identity, "type": infer_principal_type(identity) },
                    "role": role
                }),
            )
        }
        FabPath::VirtualWorkspaceItem { container, name, .. } => {
            let obj = ctx.resolve_virtual_workspace_item(*container, name).await?;
            let id = str_field(&obj, "id")?;
            let ep = match container {
                VirtualWorkspaceType::Connection => format!("connections/{}/roleAssignments", id),
                VirtualWorkspaceType::Gateway => format!("gateways/{}/roleAssignments", id),
                _ => {
                    return Err(FabError::new(
                        ErrorCode::NotSupported,
                        format!("acl set is not supported on '{}'.", parsed),
                    ));
                }
            };
            (
                ep,
                json!({
                    "principal": { "id": identity, "type": infer_principal_type(identity) },
                    "role": role
                }),
            )
        }
        _ => {
            return Err(FabError::new(
                ErrorCode::NotSupported,
                format!("acl set is supported on Workspaces, Connections, and Gateways (got '{}').", parsed),
            ));
        }
    };

    // Check if an existing assignment for this identity exists -> PATCH, else POST
    if let Ok(existing) = ctx.client.get_paginated(Audience::Fabric, &base_ep, None).await {
        if let Some(found) = existing.iter().find(|a| {
            a.pointer("/principal/id")
                .and_then(|v| v.as_str())
                .map(|s| s.eq_ignore_ascii_case(identity))
                .unwrap_or(false)
        }) {
            if let Some(assign_id) = found.get("id").and_then(|v| v.as_str()) {
                let resp = ctx
                    .client
                    .patch_json(&format!("{}/{}", base_ep, assign_id), json!({"role": role}))
                    .await?;
                return Ok(resp.body);
            }
        }
    }

    Ok(ctx.client.post_json(&base_ep, body, false).await?.body)
}

pub async fn rm(ctx: &FabContext, raw_path: &str, identity: &str) -> FabResult<Value> {
    let cwd = ctx.cwd().await;
    let parsed = FabPath::parse(raw_path, &cwd)?;
    let base_ep = match &parsed {
        FabPath::Workspace { name, ws_type } => {
            let ws = ctx.resolve_workspace(name, *ws_type).await?;
            let ws_id = str_field(&ws, "id")?;
            format!("workspaces/{}/roleAssignments", ws_id)
        }
        FabPath::VirtualWorkspaceItem { container, name, .. } => {
            let obj = ctx.resolve_virtual_workspace_item(*container, name).await?;
            let id = str_field(&obj, "id")?;
            match container {
                VirtualWorkspaceType::Connection => format!("connections/{}/roleAssignments", id),
                VirtualWorkspaceType::Gateway => format!("gateways/{}/roleAssignments", id),
                _ => {
                    return Err(FabError::new(
                        ErrorCode::NotSupported,
                        format!("acl rm is not supported on '{}'.", parsed),
                    ));
                }
            }
        }
        _ => {
            return Err(FabError::new(
                ErrorCode::NotSupported,
                format!("acl rm is supported on Workspaces, Connections, and Gateways (got '{}').", parsed),
            ));
        }
    };

    let existing = ctx.client.get_paginated(Audience::Fabric, &base_ep, None).await?;
    let found = existing
        .iter()
        .find(|a| {
            a.get("id").and_then(|v| v.as_str()).map(|s| s.eq_ignore_ascii_case(identity)).unwrap_or(false)
                || a.pointer("/principal/id")
                    .and_then(|v| v.as_str())
                    .map(|s| s.eq_ignore_ascii_case(identity))
                    .unwrap_or(false)
        })
        .ok_or_else(|| {
            FabError::new(
                ErrorCode::NotFound,
                format!("No ACL assignment found for identity '{}'.", identity),
            )
        })?;
    let assign_id = str_field(found, "id")?;
    ctx.client.delete(&format!("{}/{}", base_ep, assign_id)).await?;
    Ok(json!({"removed": assign_id, "identity": identity}))
}

fn infer_principal_type(identity: &str) -> &'static str {
    let lower = identity.to_ascii_lowercase();
    if lower.starts_with("sp:") || lower.starts_with("serviceprincipal:") {
        "ServicePrincipal"
    } else if lower.starts_with("group:") {
        "Group"
    } else {
        "User"
    }
}

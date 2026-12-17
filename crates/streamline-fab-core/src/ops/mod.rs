//! Fabric CLI operations organized by command group.

pub mod acls;
pub mod api;
pub mod dag;
pub mod describe;
pub mod find;
pub mod fs;
pub mod jobs;
pub mod labels;
pub mod onelake;
pub mod tables;

use crate::auth::Audience;
use crate::client::FabricClient;
use crate::config::FabConfig;
use crate::error::{ErrorCode, FabError, FabResult};
use crate::path::FabPath;
use crate::types::{
    ItemType, VirtualItemContainerType, VirtualWorkspaceType, WorkspaceType,
};
use serde_json::Value;
use std::collections::HashMap;
use tokio::sync::RwLock;

/// Shared execution context for CLI, REPL, and MCP server calls.
pub struct FabContext {
    pub client: FabricClient,
    pub config: RwLock<FabConfig>,
    ws_cache: RwLock<Option<Vec<Value>>>,
}

impl FabContext {
    pub fn new(client: FabricClient, config: FabConfig) -> Self {
        Self {
            client,
            config: RwLock::new(config),
            ws_cache: RwLock::new(None),
        }
    }

    pub async fn cwd(&self) -> String {
        self.config.read().await.cwd.clone()
    }

    pub async fn invalidate_cache(&self) {
        *self.ws_cache.write().await = None;
    }

    pub async fn list_workspaces(&self) -> FabResult<Vec<Value>> {
        let use_cache = self.config.read().await.get_bool("cache_enabled");
        if use_cache {
            if let Some(ref cached) = *self.ws_cache.read().await {
                return Ok(cached.clone());
            }
        }
        let ws = self
            .client
            .get_paginated(Audience::Fabric, "workspaces", None)
            .await?;
        if use_cache {
            *self.ws_cache.write().await = Some(ws.clone());
        }
        Ok(ws)
    }

    /// Resolve a workspace by display name (case-insensitive) or GUID.
    pub async fn resolve_workspace(&self, name: &str, ws_type: WorkspaceType) -> FabResult<Value> {
        let workspaces = self.list_workspaces().await?;
        let target_low = name.to_ascii_lowercase();
        for w in workspaces {
            let id = w.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let disp = w.get("displayName").and_then(|v| v.as_str()).unwrap_or("");
            let wtype = w.get("type").and_then(|v| v.as_str()).unwrap_or("Workspace");
            let type_ok = match ws_type {
                WorkspaceType::Personal => wtype.eq_ignore_ascii_case("Personal"),
                WorkspaceType::Workspace => !wtype.eq_ignore_ascii_case("Personal") || disp.eq_ignore_ascii_case(name),
            };
            if (disp.to_ascii_lowercase() == target_low || id.eq_ignore_ascii_case(name)) && type_ok {
                return Ok(w);
            }
        }
        Err(FabError::new(
            ErrorCode::NotFound,
            format!("Workspace '{}.{}' not found.", name, ws_type),
        ))
    }

    /// Resolve nested folder path (`["A", "B"]`) inside a workspace to the leaf folder JSON object.
    pub async fn resolve_folder(&self, ws_id: &str, folder_names: &[String]) -> FabResult<Value> {
        let folders = self
            .client
            .get_paginated(
                Audience::Fabric,
                &format!("workspaces/{}/folders", ws_id),
                Some(&[("recursive".to_string(), "true".to_string())]),
            )
            .await?;

        let mut parent_id: Option<String> = None;
        let mut current: Option<Value> = None;

        for seg in folder_names {
            let found = folders.iter().find(|f| {
                let name_match = f
                    .get("displayName")
                    .and_then(|v| v.as_str())
                    .map(|s| s.eq_ignore_ascii_case(seg))
                    .unwrap_or(false);
                let p_id = f.get("parentFolderId").and_then(|v| v.as_str());
                name_match && p_id == parent_id.as_deref()
            });
            match found {
                Some(f) => {
                    parent_id = f.get("id").and_then(|v| v.as_str()).map(|s| s.to_string());
                    current = Some(f.clone());
                }
                None => {
                    return Err(FabError::new(
                        ErrorCode::NotFound,
                        format!("Folder '{}' not found in workspace '{}'.", seg, ws_id),
                    ));
                }
            }
        }
        current.ok_or_else(|| FabError::new(ErrorCode::InvalidPath, "Empty folder path"))
    }

    /// Resolve an item by name, type, and optional folder path inside a workspace.
    pub async fn resolve_item(
        &self,
        ws_id: &str,
        folders: &[String],
        name: &str,
        item_type: ItemType,
    ) -> FabResult<Value> {
        let expected_folder_id = if folders.is_empty() {
            None
        } else {
            let f = self.resolve_folder(ws_id, folders).await?;
            f.get("id").and_then(|v| v.as_str()).map(|s| s.to_string())
        };

        let items = self
            .client
            .get_paginated(Audience::Fabric, &format!("workspaces/{}/items", ws_id), None)
            .await?;

        let found = items.into_iter().find(|it| {
            let name_ok = it
                .get("displayName")
                .and_then(|v| v.as_str())
                .map(|s| s.eq_ignore_ascii_case(name))
                .unwrap_or(false);
            let type_ok = it
                .get("type")
                .and_then(|v| v.as_str())
                .map(|s| s.eq_ignore_ascii_case(item_type.as_str()))
                .unwrap_or(false);
            let folder_ok = match &expected_folder_id {
                Some(fid) => it.get("folderId").and_then(|v| v.as_str()) == Some(fid.as_str()),
                None => true,
            };
            name_ok && type_ok && folder_ok
        });

        found.ok_or_else(|| {
            FabError::new(
                ErrorCode::NotFound,
                format!("Item '{}.{}' not found in workspace '{}'.", name, item_type, ws_id),
            )
        })
    }

    /// Resolve a tenant-level virtual workspace item (Capacity, Connection, Gateway, Domain).
    pub async fn resolve_virtual_workspace_item(
        &self,
        container: VirtualWorkspaceType,
        name: &str,
    ) -> FabResult<Value> {
        let items = self.list_virtual_workspace(container).await?;
        items
            .into_iter()
            .find(|v| {
                let disp = v
                    .get("displayName")
                    .or_else(|| v.get("name"))
                    .and_then(|s| s.as_str())
                    .unwrap_or("");
                let id = v.get("id").and_then(|s| s.as_str()).unwrap_or("");
                disp.eq_ignore_ascii_case(name) || id.eq_ignore_ascii_case(name)
            })
            .ok_or_else(|| {
                FabError::new(
                    ErrorCode::NotFound,
                    format!("{}/{} not found.", container, name),
                )
            })
    }

    pub async fn list_virtual_workspace(
        &self,
        container: VirtualWorkspaceType,
    ) -> FabResult<Vec<Value>> {
        let endpoint = match container {
            VirtualWorkspaceType::Capacity => "capacities",
            VirtualWorkspaceType::Connection => "connections",
            VirtualWorkspaceType::Gateway => "gateways",
            VirtualWorkspaceType::Domain => "admin/domains",
        };
        let resp = self.client.get_paginated(Audience::Fabric, endpoint, None).await;
        match (container, resp) {
            (VirtualWorkspaceType::Domain, Ok(items)) if items.is_empty() => {
                // Some Fabric responses nest under `domains` instead of `value`
                let raw = self.client.get_json(endpoint).await?;
                if let Some(arr) = raw.get("domains").and_then(|v| v.as_array()) {
                    return Ok(arr.clone());
                }
                Ok(items)
            }
            (_, other) => other,
        }
    }

    pub async fn list_virtual_item_container(
        &self,
        ws_id: &str,
        container: VirtualItemContainerType,
    ) -> FabResult<Vec<Value>> {
        match container {
            VirtualItemContainerType::SparkPool => {
                self.client
                    .get_paginated(Audience::Fabric, &format!("workspaces/{}/spark/pools", ws_id), None)
                    .await
            }
            VirtualItemContainerType::ManagedIdentity => {
                let ws = self.client.get_json(&format!("workspaces/{}", ws_id)).await?;
                if let Some(identity) = ws.get("workspaceIdentity").filter(|v| !v.is_null()) {
                    Ok(vec![identity.clone()])
                } else {
                    Ok(Vec::new())
                }
            }
            VirtualItemContainerType::ManagedPrivateEndpoint => {
                self.client
                    .get_paginated(
                        Audience::Fabric,
                        &format!("workspaces/{}/managedPrivateEndpoints", ws_id),
                        None,
                    )
                    .await
            }
            VirtualItemContainerType::ExternalDataShare => {
                // External data shares live per item; aggregate across workspace items
                let items = self
                    .client
                    .get_paginated(Audience::Fabric, &format!("workspaces/{}/items", ws_id), None)
                    .await?;
                let mut all = Vec::new();
                for it in items {
                    if let Some(iid) = it.get("id").and_then(|v| v.as_str()) {
                        if let Ok(shares) = self
                            .client
                            .get_paginated(
                                Audience::Fabric,
                                &format!("workspaces/{}/items/{}/externalDataShares", ws_id, iid),
                                None,
                            )
                            .await
                        {
                            all.extend(shares);
                        }
                    }
                }
                Ok(all)
            }
        }
    }

    /// Resolve a `FabPath::Item` or `FabPath::OneLake` to `(ws_id, item_id, item_type, item_json)`.
    pub async fn resolve_item_path(&self, path: &FabPath) -> FabResult<(String, String, ItemType, Value)> {
        match path {
            FabPath::Item {
                workspace,
                ws_type,
                folders,
                name,
                item_type,
            } => {
                let ws = self.resolve_workspace(workspace, *ws_type).await?;
                let ws_id = str_field(&ws, "id")?;
                let item = self.resolve_item(&ws_id, folders, name, *item_type).await?;
                let item_id = str_field(&item, "id")?;
                Ok((ws_id, item_id, *item_type, item))
            }
            FabPath::OneLake {
                workspace,
                ws_type,
                folders,
                item_name,
                item_type,
                ..
            } => {
                let ws = self.resolve_workspace(workspace, *ws_type).await?;
                let ws_id = str_field(&ws, "id")?;
                let item = self.resolve_item(&ws_id, folders, item_name, *item_type).await?;
                let item_id = str_field(&item, "id")?;
                Ok((ws_id, item_id, *item_type, item))
            }
            _ => Err(FabError::new(
                ErrorCode::InvalidPath,
                format!("Expected a Fabric item path, got '{}'", path),
            )),
        }
    }

    pub async fn folder_id_map(&self, ws_id: &str) -> FabResult<HashMap<String, Value>> {
        let folders = self
            .client
            .get_paginated(
                Audience::Fabric,
                &format!("workspaces/{}/folders", ws_id),
                Some(&[("recursive".to_string(), "true".to_string())]),
            )
            .await
            .unwrap_or_default();
        let mut map = HashMap::new();
        for f in folders {
            if let Some(id) = f.get("id").and_then(|v| v.as_str()) {
                map.insert(id.to_string(), f);
            }
        }
        Ok(map)
    }
}

pub fn str_field(v: &Value, key: &str) -> FabResult<String> {
    v.get(key)
        .and_then(|s| s.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| {
            FabError::new(
                ErrorCode::UnexpectedError,
                format!("Response object missing expected string field '{}'", key),
            )
        })
}

pub fn load_json_input(raw_input: &str) -> FabResult<Value> {
    let trimmed = raw_input.trim();
    if trimmed.starts_with('{') || trimmed.starts_with('[') || trimmed.starts_with('"') {
        return serde_json::from_str(trimmed)
            .map_err(|e| FabError::new(ErrorCode::InvalidJson, format!("Invalid JSON input: {}", e)));
    }
    let path = std::path::Path::new(trimmed);
    if path.exists() && path.is_file() {
        let content = std::fs::read_to_string(path).map_err(|e| {
            FabError::new(
                ErrorCode::InvalidInput,
                format!("Failed reading input file '{}': {}", trimmed, e),
            )
        })?;
        return serde_json::from_str(&content)
            .map_err(|e| FabError::new(ErrorCode::InvalidJson, format!("Invalid JSON in '{}': {}", trimmed, e)));
    }
    // Treat plain scalar as JSON string/bool/number
    if trimmed.eq_ignore_ascii_case("true") {
        Ok(Value::Bool(true))
    } else if trimmed.eq_ignore_ascii_case("false") {
        Ok(Value::Bool(false))
    } else if let Ok(n) = trimmed.parse::<i64>() {
        Ok(Value::Number(n.into()))
    } else {
        Ok(Value::String(trimmed.to_string()))
    }
}

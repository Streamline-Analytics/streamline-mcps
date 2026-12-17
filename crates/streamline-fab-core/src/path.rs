//! Virtual Fabric filesystem path parser matching `microsoft/fabric-cli` `v1.9.0`.
//!
//! Supported path forms:
//! - `/` (Tenant root)
//! - `/MyWs.Workspace` or `/My workspace.Personal`
//! - `/.capacities`, `/.capacities/mycap.Capacity`, `/.connections/...`, `/.domains/...`, `/.gateways/...`
//! - `/MyWs.Workspace/MyFolder.Folder/Sub.Folder/MyReport.Report`
//! - `/MyWs.Workspace/MyLH.Lakehouse/Files/raw/data.parquet`
//! - `/MyWs.Workspace/.sparkpools/pool1.SparkPool` (and `.managedidentities`, `.managedprivateendpoints`, `.externaldatashares`)
//! - Relative paths resolved against CWD (`.`, `..`, `~`, `MyItem.Notebook`)

use crate::error::{ErrorCode, FabError, FabResult};
use crate::types::{
    ItemType, VirtualItemContainerType, VirtualItemType, VirtualWorkspaceItemType,
    VirtualWorkspaceType, WorkspaceType,
};
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FabPath {
    Tenant,
    VirtualWorkspace(VirtualWorkspaceType),
    VirtualWorkspaceItem {
        container: VirtualWorkspaceType,
        name: String,
        item_type: VirtualWorkspaceItemType,
    },
    Workspace {
        name: String,
        ws_type: WorkspaceType,
    },
    Folder {
        workspace: String,
        ws_type: WorkspaceType,
        folders: Vec<String>,
    },
    VirtualItemContainer {
        workspace: String,
        ws_type: WorkspaceType,
        container: VirtualItemContainerType,
    },
    VirtualItem {
        workspace: String,
        ws_type: WorkspaceType,
        container: VirtualItemContainerType,
        name: String,
        item_type: VirtualItemType,
    },
    Item {
        workspace: String,
        ws_type: WorkspaceType,
        folders: Vec<String>,
        name: String,
        item_type: ItemType,
    },
    OneLake {
        workspace: String,
        ws_type: WorkspaceType,
        folders: Vec<String>,
        item_name: String,
        item_type: ItemType,
        /// Subpath inside the item, e.g. `["Files", "raw", "data.parquet"]` or `["Tables", "orders"]`
        subpath: Vec<String>,
    },
}

impl FabPath {
    /// Parse a Fabric virtual path (resolving relative paths against `cwd`).
    pub fn parse(raw: &str, cwd: &str) -> FabResult<Self> {
        let normalized = normalize_virtual_path(raw, cwd);
        if normalized == "/" {
            return Ok(Self::Tenant);
        }

        let segments: Vec<&str> = normalized
            .trim_start_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        if segments.is_empty() {
            return Ok(Self::Tenant);
        }

        let first = segments[0];

        // 1. Virtual workspaces: /.capacities, /.connections, /.gateways, /.domains
        if first.starts_with('.') {
            let vws = VirtualWorkspaceType::from_str_ci(first)?;
            if segments.len() == 1 {
                return Ok(Self::VirtualWorkspace(vws));
            }
            if segments.len() == 2 {
                let (name, ext) = split_name_ext(segments[1])?;
                let item_type = VirtualWorkspaceItemType::from_str_ci(ext)?;
                if item_type != vws.item_type() {
                    return Err(FabError::new(
                        ErrorCode::InvalidPath,
                        format!(
                            "Type '.{}' does not belong inside '{}'",
                            item_type, vws
                        ),
                    ));
                }
                return Ok(Self::VirtualWorkspaceItem {
                    container: vws,
                    name: name.to_string(),
                    item_type,
                });
            }
            return Err(FabError::new(
                ErrorCode::InvalidPath,
                format!("Path '{}' is too deep under '{}'", raw, vws),
            ));
        }

        // 2. Regular / Personal workspace
        let (ws_name, ws_ext) = split_name_ext(first)?;
        let ws_type = WorkspaceType::from_str_ci(ws_ext)?;
        if segments.len() == 1 {
            return Ok(Self::Workspace {
                name: ws_name.to_string(),
                ws_type,
            });
        }

        let second = segments[1];

        // 3. Workspace virtual item containers (.sparkpools, .managedidentities, ...)
        if second.starts_with('.') {
            let vic = VirtualItemContainerType::from_str_ci(second)?;
            if segments.len() == 2 {
                return Ok(Self::VirtualItemContainer {
                    workspace: ws_name.to_string(),
                    ws_type,
                    container: vic,
                });
            }
            if segments.len() == 3 {
                let (name, ext) = split_name_ext(segments[2])?;
                let item_type = VirtualItemType::from_str_ci(ext)?;
                if item_type != vic.item_type() {
                    return Err(FabError::new(
                        ErrorCode::InvalidPath,
                        format!("Type '.{}' does not belong inside '{}'", item_type, vic),
                    ));
                }
                return Ok(Self::VirtualItem {
                    workspace: ws_name.to_string(),
                    ws_type,
                    container: vic,
                    name: name.to_string(),
                    item_type,
                });
            }
            return Err(FabError::new(
                ErrorCode::InvalidPath,
                format!("Path '{}' is too deep under '{}'", raw, vic),
            ));
        }

        // 4. Optional nested *.Folder segments followed by optional Item + optional OneLake subpath
        let mut folders = Vec::new();
        let mut idx = 1usize;
        while idx < segments.len() {
            if let Ok((name, ext)) = split_name_ext(segments[idx]) {
                if ext.eq_ignore_ascii_case("folder") {
                    folders.push(name.to_string());
                    idx += 1;
                    continue;
                }
            }
            break;
        }

        if idx == segments.len() {
            return Ok(Self::Folder {
                workspace: ws_name.to_string(),
                ws_type,
                folders,
            });
        }

        let (item_name, item_ext) = split_name_ext(segments[idx])?;
        let item_type = ItemType::from_str_ci(item_ext)?;
        if idx + 1 == segments.len() {
            return Ok(Self::Item {
                workspace: ws_name.to_string(),
                ws_type,
                folders,
                name: item_name.to_string(),
                item_type,
            });
        }

        // Remaining segments are OneLake subpath (e.g. Files/..., Tables/...)
        let subpath: Vec<String> = segments[idx + 1..].iter().map(|s| (*s).to_string()).collect();
        Ok(Self::OneLake {
            workspace: ws_name.to_string(),
            ws_type,
            folders,
            item_name: item_name.to_string(),
            item_type,
            subpath,
        })
    }

    /// Return the canonical Fabric virtual path string.
    pub fn to_canonical(&self) -> String {
        match self {
            Self::Tenant => "/".to_string(),
            Self::VirtualWorkspace(vws) => format!("/{}", vws),
            Self::VirtualWorkspaceItem {
                container,
                name,
                item_type,
            } => format!("/{}/{}.{}", container, name, item_type),
            Self::Workspace { name, ws_type } => format!("/{}.{}", name, ws_type),
            Self::Folder {
                workspace,
                ws_type,
                folders,
            } => {
                let mut s = format!("/{}.{}", workspace, ws_type);
                for f in folders {
                    s.push_str(&format!("/{}.Folder", f));
                }
                s
            }
            Self::VirtualItemContainer {
                workspace,
                ws_type,
                container,
            } => format!("/{}.{}/{}", workspace, ws_type, container),
            Self::VirtualItem {
                workspace,
                ws_type,
                container,
                name,
                item_type,
            } => format!("/{}.{}/{}/{}.{}", workspace, ws_type, container, name, item_type),
            Self::Item {
                workspace,
                ws_type,
                folders,
                name,
                item_type,
            } => {
                let mut s = format!("/{}.{}", workspace, ws_type);
                for f in folders {
                    s.push_str(&format!("/{}.Folder", f));
                }
                s.push_str(&format!("/{}.{}", name, item_type));
                s
            }
            Self::OneLake {
                workspace,
                ws_type,
                folders,
                item_name,
                item_type,
                subpath,
            } => {
                let mut s = format!("/{}.{}", workspace, ws_type);
                for f in folders {
                    s.push_str(&format!("/{}.Folder", f));
                }
                s.push_str(&format!("/{}.{}", item_name, item_type));
                for seg in subpath {
                    s.push('/');
                    s.push_str(seg);
                }
                s
            }
        }
    }

    pub fn workspace_name(&self) -> Option<&str> {
        match self {
            Self::Workspace { name, .. }
            | Self::Folder { workspace: name, .. }
            | Self::VirtualItemContainer { workspace: name, .. }
            | Self::VirtualItem { workspace: name, .. }
            | Self::Item { workspace: name, .. }
            | Self::OneLake { workspace: name, .. } => Some(name),
            _ => None,
        }
    }
}

impl fmt::Display for FabPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_canonical())
    }
}

/// Distinguish whether a path string looks like a local OS path vs a Fabric virtual path.
pub fn is_local_path(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty() {
        return false;
    }
    // Windows drive path e.g. C:\foo or C:/foo
    if s.len() >= 2 && s.as_bytes()[0].is_ascii_alphabetic() && s.as_bytes()[1] == b':' {
        return true;
    }
    if s.starts_with("./")
        || s.starts_with("../")
        || s.starts_with("~/")
        || s.starts_with(".\\")
        || s.starts_with("..\\")
    {
        return true;
    }
    // If it doesn't parse as a valid Fabric virtual path and exists on local disk or starts with /tmp|/Users|/home
    if s.starts_with("/tmp/")
        || s.starts_with("/Users/")
        || s.starts_with("/home/")
        || s.starts_with("/var/")
    {
        return true;
    }
    FabPath::parse(s, "/").is_err()
}

pub fn normalize_virtual_path(raw: &str, cwd: &str) -> String {
    let trimmed = raw.trim().replace('\\', "/");
    let combined = if trimmed.is_empty() || trimmed == "." {
        cwd.to_string()
    } else if trimmed == "~" {
        "/".to_string()
    } else if let Some(rest) = trimmed.strip_prefix("~/") {
        format!("/{}", rest)
    } else if trimmed.starts_with('/') {
        trimmed
    } else {
        format!("{}/{}", cwd.trim_end_matches('/'), trimmed)
    };

    let mut stack: Vec<&str> = Vec::new();
    for seg in combined.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", stack.join("/"))
    }
}

pub fn split_name_ext(segment: &str) -> FabResult<(&str, &str)> {
    let Some((name, ext)) = segment.rsplit_once('.') else {
        return Err(FabError::new(
            ErrorCode::InvalidPath,
            format!(
                "Segment '{}' is missing a Fabric type suffix (e.g. '.Workspace', '.Lakehouse', '.Report')",
                segment
            ),
        ));
    };
    if name.is_empty() || ext.is_empty() {
        return Err(FabError::new(
            ErrorCode::InvalidPath,
            format!("Invalid Fabric path segment '{}'", segment),
        ));
    }
    Ok((name, ext))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_fabric_hierarchy_levels() {
        assert_eq!(FabPath::parse("/", "/").unwrap(), FabPath::Tenant);
        assert_eq!(
            FabPath::parse("/.capacities/F64.Capacity", "/").unwrap().to_canonical(),
            "/.capacities/F64.Capacity"
        );
        assert_eq!(
            FabPath::parse("Sales.Lakehouse/Files/raw/a.csv", "/Analytics.Workspace")
                .unwrap()
                .to_canonical(),
            "/Analytics.Workspace/Sales.Lakehouse/Files/raw/a.csv"
        );
        assert_eq!(
            FabPath::parse("../Other.Workspace/Sub.Folder/Dash.Report", "/Analytics.Workspace")
                .unwrap()
                .to_canonical(),
            "/Other.Workspace/Sub.Folder/Dash.Report"
        );
        assert_eq!(
            FabPath::parse("/Ws.Workspace/.sparkpools/Pool1.SparkPool", "/")
                .unwrap()
                .to_canonical(),
            "/Ws.Workspace/.sparkpools/Pool1.SparkPool"
        );
    }

    #[test]
    fn distinguishes_local_vs_fabric_paths() {
        assert!(is_local_path("./export"));
        assert!(is_local_path("/tmp/out"));
        assert!(is_local_path(r"C:\exports\report"));
        assert!(!is_local_path("/Analytics.Workspace/Sales.Lakehouse/Files/data.csv"));
    }
}

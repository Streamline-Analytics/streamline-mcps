//! `desc` command showing supported commands and capabilities for any Fabric path or item type.

use crate::error::FabResult;
use crate::path::FabPath;
use crate::types::{ItemType, ALL_ITEM_SPECS, UPSTREAM_FAB_VERSION};
use serde_json::{json, Value};

pub fn describe(raw_path: Option<&str>, cwd: &str) -> FabResult<Value> {
    let Some(target) = raw_path.filter(|s| !s.trim().is_empty()) else {
        let item_types: Vec<&str> = ALL_ITEM_SPECS.iter().map(|s| s.canonical).collect();
        return Ok(json!({
            "upstreamParityVersion": UPSTREAM_FAB_VERSION,
            "supportedCommands": [
                "auth (login, logout, status)",
                "config (ls, get, set, clear-cache)",
                "ls, cd, pwd, exists, get, set, mkdir, rm, cp, mv, ln",
                "export, bulk-export, import, deploy, open, start, stop, assign, unassign, clear",
                "job (start, run, run-list, run-status, run-cancel, run-sch, run-update, run-rm)",
                "acl (ls, get, set, rm)",
                "label (set, rm, list-local)",
                "table (schema, load, optimize, vacuum)",
                "api, desc, find, extension, mcp"
            ],
            "itemTypeCount": item_types.len(),
            "itemTypes": item_types
        }));
    };

    // Allow passing an item type directly (e.g. `desc Lakehouse` or `desc .Lakehouse`)
    let stripped = target.trim().trim_start_matches('.');
    if let Ok(itype) = ItemType::from_str_ci(stripped) {
        return Ok(describe_item_type(itype));
    }

    let parsed = FabPath::parse(target, cwd)?;
    let desc = match parsed {
        FabPath::Tenant => json!({
            "element": "Tenant",
            "path": "/",
            "commands": ["ls", "cd", "pwd", "find", "api", "config", "auth"]
        }),
        FabPath::Workspace { .. } => json!({
            "element": "Workspace",
            "path": parsed.to_canonical(),
            "commands": ["ls", "cd", "exists", "get", "set", "mkdir", "rm", "export -a", "bulk-export", "open", "acl", "assign", "unassign"]
        }),
        FabPath::Folder { .. } => json!({
            "element": "Folder",
            "path": parsed.to_canonical(),
            "commands": ["ls", "cd", "exists", "get", "set", "mkdir", "rm", "mv", "bulk-export"]
        }),
        FabPath::VirtualWorkspace(vws) => json!({
            "element": "VirtualWorkspace",
            "path": format!("/{}", vws),
            "commands": ["ls", "cd", "exists", "mkdir"]
        }),
        FabPath::VirtualWorkspaceItem { item_type, .. } => json!({
            "element": item_type.as_str(),
            "path": parsed.to_canonical(),
            "commands": ["exists", "get", "set", "rm", "acl", "start", "stop", "assign", "unassign"]
        }),
        FabPath::VirtualItemContainer { container, .. } => json!({
            "element": container.as_str(),
            "path": parsed.to_canonical(),
            "commands": ["ls", "cd", "mkdir"]
        }),
        FabPath::VirtualItem { item_type, .. } => json!({
            "element": item_type.as_str(),
            "path": parsed.to_canonical(),
            "commands": ["exists", "get", "rm"]
        }),
        FabPath::Item { item_type, .. } => describe_item_type(item_type),
        FabPath::OneLake { item_type, .. } => json!({
            "element": "OneLake",
            "itemType": item_type.as_str(),
            "path": parsed.to_canonical(),
            "commands": ["ls", "exists", "mkdir", "rm", "cp", "mv", "ln", "acl ls", "table schema", "table load", "table optimize", "table vacuum"]
        }),
    };
    Ok(desc)
}

fn describe_item_type(itype: ItemType) -> Value {
    let spec = itype.spec();
    let mut cmds = vec!["exists", "get", "set", "rm", "cp", "mv", "open", "acl ls", "label set", "label rm"];
    if spec.default_definition_format.is_some() {
        cmds.extend(["export", "import"]);
    }
    if spec.job_type.is_some() || itype == ItemType::SemanticModel {
        cmds.extend(["job start", "job run", "job run-list", "job run-status", "job run-cancel", "job run-sch"]);
    }
    if !spec.onelake_folders.is_empty() {
        cmds.extend(["ls", "cp (OneLake)", "ln"]);
    }
    if itype == ItemType::Lakehouse {
        cmds.extend(["table schema", "table load", "table optimize", "table vacuum"]);
    }
    if itype == ItemType::MirroredDatabase {
        cmds.extend(["start", "stop"]);
    }
    json!({
        "itemType": spec.canonical,
        "apiUri": spec.api_uri,
        "portalUri": spec.portal_uri,
        "jobType": spec.job_type.map(|j| j.as_str()),
        "onelakeFolders": spec.onelake_folders,
        "onelakeWritableFolders": spec.onelake_writable_folders,
        "commands": cmds
    })
}

//! OneLake DFS (ADLS Gen2 REST API) operations with parallel async recursive copy.

use crate::error::{ErrorCode, FabError, FabResult};
use crate::ops::FabContext;
use crate::path::FabPath;
use futures::stream::{self, StreamExt};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;
use walkdir::WalkDir;

const UPLOAD_CHUNK_SIZE: usize = 4 * 1024 * 1024; // 4 MiB chunks

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OneLakeEntry {
    pub name: String,
    pub full_path: String,
    pub is_directory: bool,
    pub content_length: u64,
    pub last_modified: String,
}

/// Build the ADLS Gen2 relative path `{ws_id}/{item_id}/{subpath...}`.
pub async fn resolve_dfs_target(ctx: &FabContext, path: &FabPath) -> FabResult<(String, String, Vec<String>)> {
    match path {
        FabPath::OneLake { subpath, .. } => {
            let (ws_id, item_id, _, _) = ctx.resolve_item_path(path).await?;
            Ok((ws_id, item_id, subpath.clone()))
        }
        FabPath::Item { .. } => {
            let (ws_id, item_id, _, _) = ctx.resolve_item_path(path).await?;
            Ok((ws_id, item_id, Vec::new()))
        }
        _ => Err(FabError::new(
            ErrorCode::InvalidPath,
            format!("Expected a OneLake path, got '{}'", path),
        )),
    }
}

pub async fn ls(ctx: &FabContext, path: &FabPath, recursive: bool) -> FabResult<Vec<OneLakeEntry>> {
    let (ws_id, item_id, subpath) = resolve_dfs_target(ctx, path).await?;
    let dir = if subpath.is_empty() {
        item_id.clone()
    } else {
        format!("{}/{}", item_id, subpath.join("/"))
    };
    let rec = if recursive { "true" } else { "false" };
    let prefix = format!("{}/", dir.trim_end_matches('/'));
    let mut entries = Vec::new();
    let mut continuation: Option<String> = None;

    for _ in 0..500 {
        let mut q: Vec<(&str, &str)> = vec![
            ("resource", "filesystem"),
            ("recursive", rec),
            ("directory", &dir),
        ];
        if let Some(ref cont) = continuation {
            q.push(("continuation", cont.as_str()));
        }
        let (_, headers, bytes) = ctx
            .client
            .onelake_request(Method::GET, &ws_id, &q, None, None)
            .await?;

        let parsed: Value = serde_json::from_slice(&bytes).map_err(|e| {
            FabError::new(
                ErrorCode::InvalidJson,
                format!("Invalid OneLake listing JSON: {}", e),
            )
        })?;

        if let Some(arr) = parsed.get("paths").and_then(|v| v.as_array()) {
            for p in arr {
                let full = p
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let rel = full.strip_prefix(&prefix).unwrap_or(&full).to_string();
                let is_dir = p
                    .get("isDirectory")
                    .and_then(|v| {
                        v.as_str()
                            .map(|s| s.eq_ignore_ascii_case("true"))
                            .or_else(|| v.as_bool())
                    })
                    .unwrap_or(false);
                let len = p
                    .get("contentLength")
                    .and_then(|v| {
                        v.as_str()
                            .and_then(|s| s.parse::<u64>().ok())
                            .or_else(|| v.as_u64())
                    })
                    .unwrap_or(0);
                let last_mod = p
                    .get("lastModified")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                entries.push(OneLakeEntry {
                    name: rel,
                    full_path: full,
                    is_directory: is_dir,
                    content_length: len,
                    last_modified: last_mod,
                });
            }
        }
        continuation = headers
            .get("x-ms-continuation")
            .filter(|s| !s.is_empty())
            .cloned();
        if continuation.is_none() {
            break;
        }
    }
    Ok(entries)
}

pub async fn exists(ctx: &FabContext, path: &FabPath) -> FabResult<bool> {
    let (ws_id, item_id, subpath) = resolve_dfs_target(ctx, path).await?;
    let rel = format!("{}/{}/{}", ws_id, item_id, subpath.join("/"));
    match ctx
        .client
        .onelake_request(Method::HEAD, &rel, &[], None, None)
        .await
    {
        Ok(_) => Ok(true),
        Err(e) if e.status == Some(404) => Ok(false),
        Err(e) => Err(e),
    }
}

pub async fn mkdir(ctx: &FabContext, path: &FabPath) -> FabResult<()> {
    let (ws_id, item_id, subpath) = resolve_dfs_target(ctx, path).await?;
    if subpath.is_empty() {
        return Err(FabError::new(
            ErrorCode::InvalidPath,
            "Invalid OneLake directory path. Only supported within /Files (or writable folders).",
        ));
    }
    let rel = format!("{}/{}/{}", ws_id, item_id, subpath.join("/"));
    ctx.client
        .onelake_request(Method::PUT, &rel, &[("resource", "directory")], None, None)
        .await?;
    Ok(())
}

pub async fn rm(ctx: &FabContext, path: &FabPath) -> FabResult<()> {
    let (ws_id, item_id, subpath) = resolve_dfs_target(ctx, path).await?;
    if subpath.is_empty() {
        return Err(FabError::new(
            ErrorCode::InvalidOperation,
            "Cannot delete OneLake root via OneLake rm.",
        ));
    }
    let rel = format!("{}/{}/{}", ws_id, item_id, subpath.join("/"));
    ctx.client
        .onelake_request(Method::DELETE, &rel, &[("recursive", "true")], None, None)
        .await?;
    Ok(())
}

pub async fn upload_bytes(ctx: &FabContext, dfs_rel_path: &str, data: &[u8]) -> FabResult<()> {
    // 1. Create empty file resource
    ctx.client
        .onelake_request(Method::PUT, dfs_rel_path, &[("resource", "file")], None, None)
        .await?;

    // 2. Append in 4 MiB chunks
    let mut offset = 0usize;
    while offset < data.len() {
        let end = (offset + UPLOAD_CHUNK_SIZE).min(data.len());
        let chunk = data[offset..end].to_vec();
        let pos_str = offset.to_string();
        ctx.client
            .onelake_request(
                Method::PATCH,
                dfs_rel_path,
                &[("action", "append"), ("position", &pos_str)],
                Some(chunk),
                None,
            )
            .await?;
        offset = end;
    }

    // 3. Flush to commit file length
    let total_str = data.len().to_string();
    ctx.client
        .onelake_request(
            Method::PATCH,
            dfs_rel_path,
            &[("action", "flush"), ("position", &total_str)],
            None,
            None,
        )
        .await?;
    Ok(())
}

pub async fn download_bytes(ctx: &FabContext, dfs_rel_path: &str) -> FabResult<Vec<u8>> {
    let (_, _, bytes) = ctx
        .client
        .onelake_request(Method::GET, dfs_rel_path, &[], None, None)
        .await?;
    Ok(bytes)
}

/// Copy local file/directory -> OneLake (parallelized up to 8 concurrent uploads).
pub async fn cp_local_to_onelake(
    ctx: &FabContext,
    local: &Path,
    dest: &FabPath,
    recursive: bool,
) -> FabResult<Value> {
    let meta = tokio::fs::symlink_metadata(local).await.map_err(|_| {
        FabError::new(
            ErrorCode::NotFound,
            format!("Local path '{}' does not exist.", local.display()),
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(FabError::new(
            ErrorCode::InvalidInput,
            format!("Refusing symlink source '{}'.", local.display()),
        ));
    }
    let (ws_id, item_id, subpath) = resolve_dfs_target(ctx, dest).await?;
    let base_dfs = if subpath.is_empty() {
        format!("{}/{}", ws_id, item_id)
    } else {
        format!("{}/{}/{}", ws_id, item_id, subpath.join("/"))
    };

    if meta.is_file() {
        let data = tokio::fs::read(local).await.map_err(|e| {
            FabError::new(ErrorCode::UnexpectedError, format!("Read error: {}", e))
        })?;
        // If destination points to a root folder (Files/Tables/Libs/Main) or an existing directory, append filename
        let is_dest_dir = subpath.len() <= 1
            || matches!(
                subpath.last().map(|s| s.as_str()),
                Some("Files" | "Tables" | "Libs" | "Main")
            );
        let target = if is_dest_dir {
            let fname = local.file_name().and_then(|s| s.to_str()).unwrap_or("file");
            format!("{}/{}", base_dfs.trim_end_matches('/'), fname)
        } else {
            base_dfs
        };
        upload_bytes(ctx, &target, &data).await?;
        return Ok(json!({"copied": 1, "destination": target}));
    }

    if !recursive {
        return Err(FabError::new(
            ErrorCode::InvalidOperation,
            "Source is a directory. Pass -r/--recursive to copy directories.",
        ));
    }

    let mut files = Vec::new();
    for entry in WalkDir::new(local).follow_links(false) {
        let entry = entry.map_err(|e| FabError::new(ErrorCode::UnexpectedError, e.to_string()))?;
        if entry.file_type().is_file() {
            let rel = entry
                .path()
                .strip_prefix(local)
                .unwrap_or(entry.path())
                .to_string_lossy()
                .replace('\\', "/");
            files.push((entry.path().to_path_buf(), format!("{}/{}", base_dfs.trim_end_matches('/'), rel)));
        }
    }

    let total = files.len();
    let results: Vec<FabResult<()>> = stream::iter(files)
        .map(|(src_path, dfs_dest)| async move {
            let data = tokio::fs::read(&src_path).await.map_err(|e| {
                FabError::new(ErrorCode::UnexpectedError, format!("Read {}: {}", src_path.display(), e))
            })?;
            upload_bytes(ctx, &dfs_dest, &data).await
        })
        .buffer_unordered(8)
        .collect()
        .await;

    for r in results {
        r?;
    }
    Ok(json!({"copied": total, "destination": dest.to_canonical()}))
}

/// Copy OneLake file/directory -> local filesystem (parallelized up to 8 concurrent downloads).
pub async fn cp_onelake_to_local(
    ctx: &FabContext,
    src: &FabPath,
    local_dest: &Path,
    recursive: bool,
    force: bool,
) -> FabResult<Value> {
    let (ws_id, item_id, subpath) = resolve_dfs_target(ctx, src).await?;
    if !recursive {
        let dfs_rel = format!("{}/{}/{}", ws_id, item_id, subpath.join("/"));
        let target = if local_dest.is_dir() {
            let raw_name = subpath.last().map(|s| s.as_str()).unwrap_or("download");
            let fname = sanitize_single_filename(raw_name)?;
            local_dest.join(fname)
        } else {
            local_dest.to_path_buf()
        };
        ensure_safe_write_target(&target, force).await?;
        let bytes = download_bytes(ctx, &dfs_rel).await?;
        if let Some(parent) = target.parent() {
            tokio::fs::create_dir_all(parent).await.ok();
        }
        tokio::fs::write(&target, &bytes).await.map_err(|e| {
            FabError::new(ErrorCode::UnexpectedError, format!("Write {}: {}", target.display(), e))
        })?;
        return Ok(json!({"copied": 1, "destination": target.display().to_string()}));
    }

    let entries = ls(ctx, src, true).await?;
    let files: Vec<OneLakeEntry> = entries.into_iter().filter(|e| !e.is_directory).collect();
    let total = files.len();
    let dest_root = local_dest.to_path_buf();
    let ws_clone = ws_id.clone();

    let results: Vec<FabResult<()>> = stream::iter(files)
        .map(|entry| {
            let dest_root = dest_root.clone();
            let ws_clone = ws_clone.clone();
            async move {
                let clean_rel = sanitize_relative_path(&entry.name)?;
                let target = dest_root.join(clean_rel);
                ensure_safe_write_target(&target, force).await?;
                if let Some(parent) = target.parent() {
                    tokio::fs::create_dir_all(parent).await.map_err(|e| {
                        FabError::new(ErrorCode::UnexpectedError, e.to_string())
                    })?;
                }
                let dfs_rel = format!("{}/{}", ws_clone, entry.full_path);
                let bytes = download_bytes(ctx, &dfs_rel).await?;
                tokio::fs::write(&target, &bytes).await.map_err(|e| {
                    FabError::new(ErrorCode::UnexpectedError, e.to_string())
                })?;
                Ok(())
            }
        })
        .buffer_unordered(8)
        .collect()
        .await;

    for r in results {
        r?;
    }
    Ok(json!({"copied": total, "destination": local_dest.display().to_string()}))
}

/// Copy OneLake -> OneLake (single file or recursive directory).
pub async fn cp_onelake_to_onelake(
    ctx: &FabContext,
    src: &FabPath,
    dest: &FabPath,
    recursive: bool,
) -> FabResult<Value> {
    let (src_ws, src_item, src_sub) = resolve_dfs_target(ctx, src).await?;
    let (dst_ws, dst_item, dst_sub) = resolve_dfs_target(ctx, dest).await?;
    let dst_base = format!("{}/{}/{}", dst_ws, dst_item, dst_sub.join("/"));

    if !recursive {
        let src_rel = format!("{}/{}/{}", src_ws, src_item, src_sub.join("/"));
        let bytes = download_bytes(ctx, &src_rel).await?;
        upload_bytes(ctx, &dst_base, &bytes).await?;
        return Ok(json!({"copied": 1, "destination": dest.to_canonical()}));
    }

    let entries = ls(ctx, src, true).await?;
    let files: Vec<OneLakeEntry> = entries.into_iter().filter(|e| !e.is_directory).collect();
    let total = files.len();

    let results: Vec<FabResult<()>> = stream::iter(files)
        .map(|entry| {
            let src_ws = src_ws.clone();
            let dst_base = dst_base.clone();
            async move {
                let src_rel = format!("{}/{}", src_ws, entry.full_path);
                let dst_rel = format!("{}/{}", dst_base.trim_end_matches('/'), entry.name.trim_start_matches('/'));
                let bytes = download_bytes(ctx, &src_rel).await?;
                upload_bytes(ctx, &dst_rel, &bytes).await
            }
        })
        .buffer_unordered(8)
        .collect()
        .await;

    for r in results {
        r?;
    }
    Ok(json!({"copied": total, "destination": dest.to_canonical()}))
}

pub fn sanitize_relative_path(rel: &str) -> FabResult<std::path::PathBuf> {
    let normalized = rel.replace('\\', "/");
    let mut out = std::path::PathBuf::new();
    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".."
            || seg.contains('\0')
            || seg.chars().any(|c| c.is_control())
            || (seg.len() >= 2 && seg.as_bytes()[1] == b':')
        {
            return Err(FabError::new(
                ErrorCode::InvalidPath,
                format!("Refusing unsafe relative path '{}'", rel),
            ));
        }
        out.push(seg);
    }
    if out.as_os_str().is_empty() {
        return Err(FabError::new(
            ErrorCode::InvalidPath,
            format!("Refusing empty relative path '{}'", rel),
        ));
    }
    Ok(out)
}

/// Validate a single filename component coming from a remote API (`displayName`, folder name, etc.).
pub fn sanitize_single_filename(name: &str) -> FabResult<String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed.chars().any(|c| c.is_control())
        || (trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':')
    {
        return Err(FabError::new(
            ErrorCode::InvalidPath,
            format!("Refusing unsafe filename '{}'", name),
        ));
    }
    Ok(trimmed.to_string())
}

/// Reject symlinks and enforce `-f/--force` before writing to a local target file.
pub async fn ensure_safe_write_target(target: &Path, force: bool) -> FabResult<()> {
    if let Ok(meta) = tokio::fs::symlink_metadata(target).await {
        if meta.file_type().is_symlink() {
            return Err(FabError::new(
                ErrorCode::InvalidPath,
                format!("Refusing to write through symlink '{}'", target.display()),
            ));
        }
        if !force {
            return Err(FabError::new(
                ErrorCode::AlreadyExists,
                format!("Destination '{}' already exists. Pass -f/--force to overwrite.", target.display()),
            ));
        }
    }
    Ok(())
}

//! Persistent CLI configuration matching all `microsoft/fabric-cli` `v1.9.0` config keys.

use crate::error::{ErrorCode, FabError, FabResult};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub const CONFIG_KEY_SPECS: &[(&str, &[&str], &str)] = &[
    ("cache_enabled", &["false", "true"], "true"),
    ("context_persistence_enabled", &["false", "true"], "false"),
    ("job_cancel_ontimeout", &["false", "true"], "true"),
    ("debug_enabled", &["false", "true"], "false"),
    ("show_hidden", &["false", "true"], "false"),
    ("encryption_fallback_enabled", &["false", "true"], "false"),
    ("default_open_experience", &["fabric", "powerbi"], "fabric"),
    ("output_item_sort_criteria", &["byname", "bytype"], "byname"),
    ("output_format", &["text", "json"], "text"),
    ("folder_listing_enabled", &["false", "true"], "false"),
    ("workspace_private_links_enabled", &["false", "true"], "false"),
    ("check_cli_version_updates", &["false", "true"], "true"),
    ("local_definition_labels", &[], ""),
    ("default_az_subscription_id", &[], ""),
    ("default_az_resource_group", &[], ""),
    ("default_az_location", &[], ""),
    ("default_az_admin", &[], ""),
    ("default_capacity", &[], ""),
    ("mode", &["command_line", "interactive"], "command_line"),
];

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FabConfig {
    pub values: BTreeMap<String, String>,
    #[serde(default)]
    pub cwd: String,
    #[serde(skip)]
    pub config_dir: PathBuf,
}

impl FabConfig {
    pub fn default_config_dir() -> PathBuf {
        if let Ok(custom) = std::env::var("STREAMLINE_FAB_CONFIG_DIR") {
            if !custom.trim().is_empty() {
                return PathBuf::from(custom);
            }
        }
        dirs::config_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("streamline-fab")
    }

    pub fn load() -> FabResult<Self> {
        Self::load_from_dir(Self::default_config_dir())
    }

    pub fn load_from_dir(dir: PathBuf) -> FabResult<Self> {
        let mut values = BTreeMap::new();
        for (k, _, default) in CONFIG_KEY_SPECS {
            if !default.is_empty() {
                values.insert((*k).to_string(), (*default).to_string());
            }
        }
        let path = dir.join("config.json");
        let mut cwd = "/".to_string();
        if path.exists() {
            let raw = fs::read_to_string(&path).map_err(|e| {
                FabError::new(
                    ErrorCode::ContextLoadFailed,
                    format!("Failed reading config {}: {}", path.display(), e),
                )
            })?;
            if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&raw) {
                if let Some(obj) = parsed.get("values").and_then(|v| v.as_object()) {
                    for (k, v) in obj {
                        if let Some(s) = v.as_str() {
                            values.insert(k.clone(), s.to_string());
                        }
                    }
                } else if let Some(obj) = parsed.as_object() {
                    // Flat config compatibility
                    for (k, v) in obj {
                        if k == "cwd" {
                            continue;
                        }
                        if let Some(s) = v.as_str() {
                            values.insert(k.clone(), s.to_string());
                        }
                    }
                }
                if let Some(saved_cwd) = parsed.get("cwd").and_then(|v| v.as_str()) {
                    if !saved_cwd.is_empty() {
                        cwd = saved_cwd.to_string();
                    }
                }
            }
        }
        Ok(Self {
            values,
            cwd,
            config_dir: dir,
        })
    }

    pub fn save(&self) -> FabResult<()> {
        fs::create_dir_all(&self.config_dir).map_err(|e| {
            FabError::new(
                ErrorCode::UnexpectedError,
                format!("Failed creating config dir: {}", e),
            )
        })?;
        let path = self.config_dir.join("config.json");
        let payload = serde_json::to_string_pretty(self).map_err(|e| {
            FabError::new(ErrorCode::InvalidJson, format!("Failed serializing config: {}", e))
        })?;
        write_private_file(&path, payload.as_bytes())
    }

    pub fn get(&self, key: &str) -> FabResult<Option<String>> {
        validate_known_key(key)?;
        Ok(self.values.get(key).cloned())
    }

    pub fn set(&mut self, key: &str, value: &str) -> FabResult<()> {
        let allowed = validate_known_key(key)?;
        if !allowed.is_empty() && !allowed.iter().any(|v| v.eq_ignore_ascii_case(value)) {
            return Err(FabError::new(
                ErrorCode::InvalidInput,
                format!(
                    "Invalid value '{}' for '{}'. Allowed values: {}",
                    value,
                    key,
                    allowed.join(", ")
                ),
            ));
        }
        self.values.insert(key.to_string(), value.to_string());
        self.save()
    }

    pub fn list(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for (k, _, default) in CONFIG_KEY_SPECS {
            if let Some(v) = self.values.get(*k) {
                out.insert((*k).to_string(), v.clone());
            } else if !default.is_empty() {
                out.insert((*k).to_string(), (*default).to_string());
            }
        }
        out
    }

    pub fn get_bool(&self, key: &str) -> bool {
        self.values
            .get(key)
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
    }

    pub fn output_is_json(&self) -> bool {
        self.values
            .get("output_format")
            .map(|v| v.eq_ignore_ascii_case("json"))
            .unwrap_or(false)
    }

    pub fn cache_dir(&self) -> PathBuf {
        self.config_dir.join("cache")
    }

    pub fn clear_cache(&self) -> FabResult<usize> {
        let dir = self.cache_dir();
        if !dir.exists() {
            return Ok(0);
        }
        let mut removed = 0usize;
        for e in fs::read_dir(&dir)
            .map_err(|e| {
                FabError::new(ErrorCode::UnexpectedError, format!("Failed reading cache: {}", e))
            })?
            .flatten()
        {
            let p = e.path();
            if p.is_file() {
                let _ = fs::remove_file(p);
                removed += 1;
            } else if p.is_dir() {
                let _ = fs::remove_dir_all(p);
                removed += 1;
            }
        }
        Ok(removed)
    }

    pub fn set_cwd(&mut self, new_cwd: String) -> FabResult<()> {
        self.cwd = new_cwd;
        if self.get_bool("context_persistence_enabled") {
            self.save()?;
        }
        Ok(())
    }
}

fn validate_known_key(key: &str) -> FabResult<&'static [&'static str]> {
    for (k, allowed, _) in CONFIG_KEY_SPECS {
        if *k == key {
            return Ok(allowed);
        }
    }
    Err(FabError::new(
        ErrorCode::InvalidInput,
        format!(
            "Unknown config key '{}'. Run `streamline-fab config ls` to list supported keys.",
            key
        ),
    ))
}

pub fn write_private_file(path: &Path, bytes: &[u8]) -> FabResult<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            FabError::new(
                ErrorCode::UnexpectedError,
                format!("Failed creating {}: {}", parent.display(), e),
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(FabError::new(
                ErrorCode::InvalidPath,
                format!("Refusing to write private file through symlink '{}'", path.display()),
            ));
        }
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| {
                FabError::new(
                    ErrorCode::UnexpectedError,
                    format!("Failed opening {}: {}", path.display(), e),
                )
            })?;
        f.write_all(bytes).map_err(|e| {
            FabError::new(
                ErrorCode::UnexpectedError,
                format!("Failed writing {}: {}", path.display(), e),
            )
        })?;
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| {
            FabError::new(
                ErrorCode::EncryptionFailed,
                format!("Failed setting 0600 permissions on {}: {}", path.display(), e),
            )
        })?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, bytes).map_err(|e| {
            FabError::new(
                ErrorCode::UnexpectedError,
                format!("Failed writing {}: {}", path.display(), e),
            )
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn config_set_get_and_validation_work() {
        let dir = TempDir::new().unwrap();
        let mut cfg = FabConfig::load_from_dir(dir.path().to_path_buf()).unwrap();
        assert_eq!(cfg.get("output_format").unwrap().as_deref(), Some("text"));
        cfg.set("output_format", "json").unwrap();
        assert!(cfg.output_is_json());
        assert!(cfg.set("output_format", "xml").is_err());
        assert!(cfg.set("unknown_key", "1").is_err());

        let reloaded = FabConfig::load_from_dir(dir.path().to_path_buf()).unwrap();
        assert!(reloaded.output_is_json());
    }
}

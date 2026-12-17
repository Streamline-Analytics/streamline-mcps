//! Pure-Rust Fabric Data Pipeline DAG validator (`streamline-fab dag-validate`).
//!
//! Scans `*.DataPipeline/pipeline-content.json` files and catches real Fabric runtime bugs:
//! - `WAIT_ZERO_FORBIDDEN`: `Wait` activities with `waitTimeInSeconds < 1` (Fabric rejects 0)
//! - `DUPLICATE_ACTIVITY`: duplicate activity names in the same scope
//! - `BROKEN_DEPENDENCY`: `dependsOn` referencing a non-existent activity name
//! - `DAG_CYCLE`: circular `dependsOn` references in any activity list
//! - `TRY_CATCH_SWALLOW`: `Failed`-only error handler without a `Succeeded` sibling on the same source
//! - `EXACT_TOKEN_IF`: `IfCondition` expressions checking `contains(..., 'token')` without delimiter wrapping

use crate::error::{ErrorCode, FabError, FabResult};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;
use walkdir::WalkDir;

const MAX_PIPELINE_BYTES: u64 = 10 * 1024 * 1024;
const MAX_RECURSION_DEPTH: usize = 32;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DagFinding {
    pub rule: String,
    pub severity: String,
    pub file: String,
    pub scope: String,
    pub activity: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DagReport {
    pub pipelines_scanned: usize,
    pub activities_scanned: usize,
    pub errors: usize,
    pub warnings: usize,
    pub findings: Vec<DagFinding>,
}

pub fn validate_path(root: &Path) -> FabResult<DagReport> {
    if !root.exists() {
        return Err(FabError::new(
            ErrorCode::NotFound,
            format!("Path '{}' does not exist.", root.display()),
        ));
    }

    let mut files = Vec::new();
    if root.is_file() {
        files.push(root.to_path_buf());
    } else {
        for entry in WalkDir::new(root).follow_links(false).into_iter().flatten() {
            if entry.file_type().is_file()
                && entry
                    .file_name()
                    .to_str()
                    .map(|n| n.eq_ignore_ascii_case("pipeline-content.json"))
                    .unwrap_or(false)
            {
                files.push(entry.into_path());
            }
        }
    }
    files.sort();

    let mut findings = Vec::new();
    let mut activities_scanned = 0usize;

    for file in &files {
        let rel = if root.is_file() {
            file.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| file.display().to_string())
        } else {
            file.strip_prefix(root)
                .unwrap_or(file)
                .to_string_lossy()
                .replace('\\', "/")
        };
        if let Ok(meta) = std::fs::metadata(file) {
            if meta.len() > MAX_PIPELINE_BYTES {
                findings.push(DagFinding {
                    rule: "PIPELINE_TOO_LARGE".into(),
                    severity: "error".into(),
                    file: rel,
                    scope: "root".into(),
                    activity: String::new(),
                    message: format!(
                        "File exceeds 10 MiB safety limit ({} bytes)",
                        meta.len()
                    ),
                });
                continue;
            }
        }
        let raw = match std::fs::read_to_string(file) {
            Ok(s) => s,
            Err(e) => {
                findings.push(DagFinding {
                    rule: "PIPELINE_READ_ERROR".into(),
                    severity: "error".into(),
                    file: rel,
                    scope: "root".into(),
                    activity: String::new(),
                    message: format!("Failed reading file: {}", e),
                });
                continue;
            }
        };
        let doc: Value = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(e) => {
                findings.push(DagFinding {
                    rule: "PIPELINE_JSON_ERROR".into(),
                    severity: "error".into(),
                    file: rel,
                    scope: "root".into(),
                    activity: String::new(),
                    message: format!("Invalid JSON: {}", e),
                });
                continue;
            }
        };

        if let Some(acts) = doc.pointer("/properties/activities").and_then(|v| v.as_array()) {
            validate_activity_list(&rel, "root", acts, 0, &mut activities_scanned, &mut findings);
        }
    }

    let errors = findings.iter().filter(|f| f.severity == "error").count();
    let warnings = findings.iter().filter(|f| f.severity == "warning").count();

    Ok(DagReport {
        pipelines_scanned: files.len(),
        activities_scanned,
        errors,
        warnings,
        findings,
    })
}

fn parse_wait_seconds(v: &Value) -> Option<f64> {
    if let Some(i) = v.as_i64() {
        Some(i as f64)
    } else if let Some(f) = v.as_f64() {
        Some(f)
    } else if let Some(s) = v.as_str() {
        s.trim().parse::<f64>().ok()
    } else {
        None
    }
}

fn validate_activity_list(
    file: &str,
    scope: &str,
    acts: &[Value],
    depth: usize,
    count: &mut usize,
    findings: &mut Vec<DagFinding>,
) {
    if depth > MAX_RECURSION_DEPTH {
        findings.push(DagFinding {
            rule: "MAX_NESTING_EXCEEDED".into(),
            severity: "error".into(),
            file: file.into(),
            scope: scope.into(),
            activity: String::new(),
            message: format!("Activity nesting exceeded safety limit ({MAX_RECURSION_DEPTH})"),
        });
        return;
    }

    *count += acts.len();
    let mut names: BTreeSet<String> = BTreeSet::new();
    let mut edges: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut non_failed_sources: HashSet<String> = HashSet::new();
    let mut failed_only_handlers: Vec<(String, String)> = Vec::new();

    for act in acts {
        let name = act
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("<unnamed>")
            .to_string();
        let act_type = act.get("type").and_then(|v| v.as_str()).unwrap_or("");

        if !names.insert(name.clone()) {
            findings.push(DagFinding {
                rule: "DUPLICATE_ACTIVITY".into(),
                severity: "error".into(),
                file: file.into(),
                scope: scope.into(),
                activity: name.clone(),
                message: format!("Duplicate activity name '{}' in scope '{}'", name, scope),
            });
        }

        // Rule: Wait activity interval must be >= 1 (Fabric rejects 0)
        if act_type.eq_ignore_ascii_case("Wait") {
            if let Some(secs) = act
                .pointer("/typeProperties/waitTimeInSeconds")
                .and_then(parse_wait_seconds)
            {
                if secs < 1.0 {
                    findings.push(DagFinding {
                        rule: "WAIT_ZERO_FORBIDDEN".into(),
                        severity: "error".into(),
                        file: file.into(),
                        scope: scope.into(),
                        activity: name.clone(),
                        message: format!(
                            "Wait activity '{}' has waitTimeInSeconds={} (Fabric requires >= 1)",
                            name, secs
                        ),
                    });
                }
            }
        }

        // Rule: IfCondition expression substring safety (warning when contains() on a parameter/variable string lacks delimiter wrapping)
        if act_type.eq_ignore_ascii_case("IfCondition") {
            if let Some(expr) = act
                .pointer("/typeProperties/expression/value")
                .and_then(|v| v.as_str())
            {
                let low = expr.to_ascii_lowercase();
                let checks_var_or_param = low.contains("contains(variables(")
                    || low.contains("contains(pipeline().parameters")
                    || (low.contains("contains(") && low.contains("concat("));
                let has_delim_wrap = expr.contains("',")
                    || expr.contains(",'")
                    || expr.contains("'|")
                    || expr.contains("|'")
                    || expr.contains("';")
                    || expr.contains(";'");
                if checks_var_or_param && !has_delim_wrap {
                    findings.push(DagFinding {
                        rule: "EXACT_TOKEN_IF".into(),
                        severity: "warning".into(),
                        file: file.into(),
                        scope: scope.into(),
                        activity: name.clone(),
                        message: "IfCondition uses contains() on a variable/parameter without delimiter wrapping (e.g. ',token,'); substring collisions possible".into(),
                    });
                }
            }
        }

        // Collect dependencies
        if let Some(deps) = act.get("dependsOn").and_then(|v| v.as_array()) {
            let mut dep_names = Vec::new();
            for d in deps {
                if let Some(src) = d.get("activity").and_then(|v| v.as_str()) {
                    dep_names.push(src.to_string());
                    let conds: Vec<&str> = d
                        .get("dependencyConditions")
                        .and_then(|v| v.as_array())
                        .map(|arr| arr.iter().filter_map(|x| x.as_str()).collect())
                        .unwrap_or_default();
                    if conds
                        .iter()
                        .any(|c| c.eq_ignore_ascii_case("Succeeded") || c.eq_ignore_ascii_case("Completed"))
                    {
                        non_failed_sources.insert(src.to_string());
                    }
                    if !conds.is_empty()
                        && conds.iter().all(|c| c.eq_ignore_ascii_case("Failed"))
                    {
                        failed_only_handlers.push((name.clone(), src.to_string()));
                    }
                }
            }
            edges.insert(name.clone(), dep_names);
        }

        // Recurse into nested control-flow containers
        if let Some(true_acts) = act
            .pointer("/typeProperties/ifTrueActivities")
            .and_then(|v| v.as_array())
        {
            validate_activity_list(
                file,
                &format!("{}/{}.ifTrue", scope, name),
                true_acts,
                depth + 1,
                count,
                findings,
            );
        }
        if let Some(false_acts) = act
            .pointer("/typeProperties/ifFalseActivities")
            .and_then(|v| v.as_array())
        {
            validate_activity_list(
                file,
                &format!("{}/{}.ifFalse", scope, name),
                false_acts,
                depth + 1,
                count,
                findings,
            );
        }
        if let Some(loop_acts) = act
            .pointer("/typeProperties/activities")
            .and_then(|v| v.as_array())
        {
            validate_activity_list(
                file,
                &format!("{}/{}.activities", scope, name),
                loop_acts,
                depth + 1,
                count,
                findings,
            );
        }
        if let Some(cases) = act
            .pointer("/typeProperties/cases")
            .and_then(|v| v.as_array())
        {
            for (idx, case) in cases.iter().enumerate() {
                if let Some(c_acts) = case.get("activities").and_then(|v| v.as_array()) {
                    validate_activity_list(
                        file,
                        &format!("{}/{}.case[{}]", scope, name, idx),
                        c_acts,
                        depth + 1,
                        count,
                        findings,
                    );
                }
            }
        }
        if let Some(def_acts) = act
            .pointer("/typeProperties/defaultActivities")
            .and_then(|v| v.as_array())
        {
            validate_activity_list(
                file,
                &format!("{}/{}.default", scope, name),
                def_acts,
                depth + 1,
                count,
                findings,
            );
        }
    }

    // Broken dependency check
    for (act, deps) in &edges {
        for dep in deps {
            if !names.contains(dep) {
                findings.push(DagFinding {
                    rule: "BROKEN_DEPENDENCY".into(),
                    severity: "error".into(),
                    file: file.into(),
                    scope: scope.into(),
                    activity: act.clone(),
                    message: format!("Activity '{}' dependsOn missing activity '{}'", act, dep),
                });
            }
        }
    }

    // Deterministic cycle detection across all connected components (3-color DFS)
    let mut color: BTreeMap<&str, u8> = BTreeMap::new();
    for node in names.iter() {
        if color.get(node.as_str()).copied().unwrap_or(0) == 0
            && has_cycle(node.as_str(), &edges, &mut color)
        {
            findings.push(DagFinding {
                rule: "DAG_CYCLE".into(),
                severity: "error".into(),
                file: file.into(),
                scope: scope.into(),
                activity: node.clone(),
                message: format!("Circular dependsOn cycle detected involving '{}'", node),
            });
        }
    }

    // Try-Catch swallow detection (Failed-only handler with no Succeeded/Completed sibling on same source)
    for (handler, src) in failed_only_handlers {
        if !non_failed_sources.contains(&src) {
            findings.push(DagFinding {
                rule: "TRY_CATCH_SWALLOW".into(),
                severity: "warning".into(),
                file: file.into(),
                scope: scope.into(),
                activity: handler.clone(),
                message: format!(
                    "Failed-only handler '{}' on '{}' has no Succeeded/Completed-path sibling in '{}'; Fabric treats this as Try-Catch and marks the pipeline Succeeded even when '{}' fails",
                    handler, src, scope, src
                ),
            });
        }
    }
}

fn has_cycle<'a>(
    node: &'a str,
    edges: &'a BTreeMap<String, Vec<String>>,
    color: &mut BTreeMap<&'a str, u8>,
) -> bool {
    color.insert(node, 1);
    let mut found = false;
    if let Some(deps) = edges.get(node) {
        for dep in deps {
            match color.get(dep.as_str()).copied().unwrap_or(0) {
                1 => found = true,
                0 if has_cycle(dep.as_str(), edges, color) => found = true,
                _ => {}
            }
        }
    }
    color.insert(node, 2);
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn dag_validator_catches_wait_zero_cycles_broken_deps_and_try_catch() {
        let dir = TempDir::new().unwrap();
        let pipe_dir = dir.path().join("Sample.DataPipeline");
        std::fs::create_dir_all(&pipe_dir).unwrap();
        std::fs::write(
            pipe_dir.join("pipeline-content.json"),
            r#"{
              "properties": {
                "activities": [
                  {"name": "WaitBad", "type": "Wait", "typeProperties": {"waitTimeInSeconds": 0}},
                  {"name": "NotifyFail", "type": "WebActivity", "dependsOn": [{"activity": "WaitBad", "dependencyConditions": ["Failed"]}]},
                  {"name": "Broken", "type": "Wait", "typeProperties": {"waitTimeInSeconds": 1}, "dependsOn": [{"activity": "DoesNotExist", "dependencyConditions": ["Succeeded"]}]},
                  {"name": "CycleA", "type": "Wait", "typeProperties": {"waitTimeInSeconds": 1}, "dependsOn": [{"activity": "CycleB", "dependencyConditions": ["Succeeded"]}]},
                  {"name": "CycleB", "type": "Wait", "typeProperties": {"waitTimeInSeconds": 1}, "dependsOn": [{"activity": "CycleA", "dependencyConditions": ["Succeeded"]}]}
                ]
              }
            }"#,
        )
        .unwrap();

        let report = validate_path(dir.path()).unwrap();
        assert_eq!(report.pipelines_scanned, 1);
        assert_eq!(report.activities_scanned, 5);
        let rules: Vec<&str> = report.findings.iter().map(|f| f.rule.as_str()).collect();
        assert!(rules.contains(&"WAIT_ZERO_FORBIDDEN"));
        assert!(rules.contains(&"BROKEN_DEPENDENCY"));
        assert!(rules.contains(&"DAG_CYCLE"));
        assert!(rules.contains(&"TRY_CATCH_SWALLOW"));
    }
}

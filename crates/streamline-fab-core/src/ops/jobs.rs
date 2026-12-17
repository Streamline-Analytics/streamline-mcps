//! Fabric `job` commands matching `microsoft/fabric-cli` `v1.9.0`:
//! `start`, `run`, `run-list`, `run-status`, `run-cancel`, `run-sch`, `run-update`, `run-rm`.

use crate::auth::Audience;
use crate::error::{ErrorCode, FabError, FabResult};
use crate::ops::{load_json_input, FabContext};
use crate::path::FabPath;
use crate::query::parse_kv_params;
use crate::types::ItemType;
use reqwest::Method;
use serde_json::{json, Value};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default)]
pub struct JobRunOptions {
    pub params: Vec<String>,
    pub config: Vec<String>,
    pub input: Option<String>,
    pub wait: bool,
    pub timeout_secs: Option<u64>,
    pub polling_interval_secs: Option<u64>,
}

pub async fn start_or_run(
    ctx: &FabContext,
    raw_path: &str,
    opts: &JobRunOptions,
) -> FabResult<Value> {
    let cwd = ctx.cwd().await;
    let parsed = FabPath::parse(raw_path, &cwd)?;
    let (ws_id, item_id, item_type, _) = ctx.resolve_item_path(&parsed).await?;

    // SemanticModel refresh via Power BI REST API when invoked via `job start`/`job run`
    if item_type == ItemType::SemanticModel {
        let body = match &opts.input {
            Some(inp) => load_json_input(inp)?,
            None => json!({"notifyOption": "NoNotification"}),
        };
        let resp = ctx
            .client
            .request(
                Audience::PowerBi,
                Method::POST,
                &format!("groups/{}/datasets/{}/refreshes", ws_id, item_id),
                None,
                Some(body),
                None,
                false,
            )
            .await?;
        let req_id = resp
            .headers
            .get("x-ms-request-id")
            .cloned()
            .unwrap_or_default();
        if !opts.wait {
            return Ok(json!({
                "item": parsed.to_canonical(),
                "jobType": "SemanticModelRefresh",
                "requestId": req_id,
                "status": "Started"
            }));
        }
        return poll_semantic_model_refresh(ctx, &ws_id, &item_id, &req_id, opts).await;
    }

    let job_type = item_type.job_type().ok_or_else(|| {
        FabError::new(
            ErrorCode::NotRunnable,
            format!("Item type '{}' does not support job execution.", item_type),
        )
    })?;

    let execution_data = build_execution_data(item_type, opts)?;
    let body = if execution_data.is_null() {
        json!({})
    } else {
        json!({ "executionData": execution_data })
    };

    let ep = format!(
        "workspaces/{}/items/{}/jobs/instances?jobType={}",
        ws_id,
        item_id,
        job_type.as_str()
    );
    let resp = ctx.client.post_json(&ep, body, false).await?;

    let instance_id = resp
        .headers
        .get("location")
        .and_then(|loc| loc.trim_end_matches('/').rsplit('/').next())
        .map(|s| s.to_string())
        .or_else(|| resp.body.get("id").and_then(|v| v.as_str()).map(|s| s.to_string()))
        .unwrap_or_default();

    if !opts.wait {
        return Ok(json!({
            "id": instance_id,
            "jobType": job_type.as_str(),
            "status": "InProgress",
            "location": resp.headers.get("location").cloned().unwrap_or_default()
        }));
    }

    if instance_id.is_empty() {
        return Err(FabError::new(
            ErrorCode::UnexpectedError,
            "Fabric job trigger succeeded but returned no job instance ID to poll.",
        ));
    }

    let poll_secs = opts.polling_interval_secs.unwrap_or(5).clamp(1, 120);
    let timeout = Duration::from_secs(opts.timeout_secs.unwrap_or(3600));
    let started = Instant::now();
    let cancel_on_timeout = ctx.config.read().await.get_bool("job_cancel_ontimeout");

    loop {
        if started.elapsed() > timeout {
            if cancel_on_timeout && !instance_id.is_empty() {
                let _ = run_cancel(ctx, raw_path, &instance_id, false).await;
            }
            return Err(FabError::new(
                ErrorCode::JobFailed,
                format!("Job '{}' timed out after {}s.", instance_id, timeout.as_secs()),
            ));
        }
        tokio::time::sleep(Duration::from_secs(poll_secs)).await;
        let status_obj = run_status(ctx, raw_path, &instance_id, false).await?;
        let state = status_obj
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        match state {
            "Completed" | "Succeeded" => return Ok(status_obj),
            "Failed" | "Cancelled" | "Deduped" => {
                let reason = status_obj
                    .pointer("/failureReason/message")
                    .and_then(|v| v.as_str())
                    .unwrap_or(state);
                return Err(FabError::new(
                    ErrorCode::JobFailed,
                    format!("Job '{}' ended with status '{}': {}", instance_id, state, reason),
                ));
            }
            _ => {}
        }
    }
}

async fn poll_semantic_model_refresh(
    ctx: &FabContext,
    ws_id: &str,
    dataset_id: &str,
    expected_request_id: &str,
    opts: &JobRunOptions,
) -> FabResult<Value> {
    let poll_secs = opts.polling_interval_secs.unwrap_or(5).clamp(1, 120);
    let timeout = Duration::from_secs(opts.timeout_secs.unwrap_or(3600));
    let started = Instant::now();
    let started_utc = chrono::Utc::now() - chrono::Duration::seconds(5);
    loop {
        if started.elapsed() > timeout {
            return Err(FabError::new(
                ErrorCode::JobFailed,
                "Timed out waiting for Semantic Model refresh.",
            ));
        }
        tokio::time::sleep(Duration::from_secs(poll_secs)).await;
        let resp = ctx
            .client
            .request(
                Audience::PowerBi,
                Method::GET,
                &format!("groups/{}/datasets/{}/refreshes?$top=5", ws_id, dataset_id),
                None,
                None,
                None,
                false,
            )
            .await?;
        let candidate = resp
            .body
            .get("value")
            .and_then(|v| v.as_array())
            .and_then(|arr| {
                if !expected_request_id.is_empty() {
                    arr.iter().find(|r| {
                        r.get("requestId")
                            .and_then(|v| v.as_str())
                            .map(|s| s.eq_ignore_ascii_case(expected_request_id))
                            .unwrap_or(false)
                    })
                } else {
                    arr.iter().find(|r| {
                        r.get("startTime")
                            .and_then(|v| v.as_str())
                            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                            .map(|dt| dt.with_timezone(&chrono::Utc) >= started_utc)
                            .unwrap_or(false)
                    })
                }
            });
        if let Some(latest) = candidate {
            let status = latest.get("status").and_then(|v| v.as_str()).unwrap_or("");
            match status {
                "Completed" => return Ok(latest.clone()),
                "Failed" | "Cancelled" | "Disabled" => {
                    return Err(FabError::new(
                        ErrorCode::JobFailed,
                        format!("Semantic model refresh failed: {}", latest),
                    ));
                }
                _ => {}
            }
        }
    }
}

fn build_execution_data(item_type: ItemType, opts: &JobRunOptions) -> FabResult<Value> {
    if let Some(ref inp) = opts.input {
        return load_json_input(inp);
    }
    let params = parse_kv_params(&opts.params)?;
    let cfg = parse_kv_params(&opts.config)?;
    if params.is_empty() && cfg.is_empty() {
        return Ok(Value::Null);
    }
    let mut exec = serde_json::Map::new();
    if !params.is_empty() {
        match item_type {
            ItemType::Notebook => {
                let mut typed = serde_json::Map::new();
                for (k, v) in params {
                    let typ = match &v {
                        Value::Bool(_) => "bool",
                        Value::Number(n) if n.is_i64() => "int",
                        Value::Number(_) => "float",
                        _ => "string",
                    };
                    typed.insert(k, json!({"value": v, "type": typ}));
                }
                exec.insert("parameters".to_string(), Value::Object(typed));
            }
            ItemType::SparkJobDefinition => {
                let args_str = params
                    .into_iter()
                    .map(|(k, v)| format!("--{} {}", k, v.as_str().map(|s| s.to_string()).unwrap_or_else(|| v.to_string())))
                    .collect::<Vec<_>>()
                    .join(" ");
                exec.insert("commandLineArguments".to_string(), Value::String(args_str));
            }
            _ => {
                exec.insert("parameters".to_string(), Value::Object(params));
            }
        }
    }
    if !cfg.is_empty() {
        exec.insert("configuration".to_string(), Value::Object(cfg));
    }
    Ok(Value::Object(exec))
}

pub async fn run_list(ctx: &FabContext, raw_path: &str, schedule: bool) -> FabResult<Value> {
    let cwd = ctx.cwd().await;
    let parsed = FabPath::parse(raw_path, &cwd)?;
    let (ws_id, item_id, item_type, _) = ctx.resolve_item_path(&parsed).await?;

    if item_type == ItemType::SemanticModel && !schedule {
        let resp = ctx
            .client
            .get_paginated(
                Audience::PowerBi,
                &format!("groups/{}/datasets/{}/refreshes", ws_id, item_id),
                None,
            )
            .await?;
        return Ok(Value::Array(resp));
    }

    let ep = if schedule {
        let jt = item_type.job_type().ok_or_else(|| {
            FabError::new(ErrorCode::NotRunnable, format!("'{}' does not support schedules.", item_type))
        })?;
        format!("workspaces/{}/items/{}/jobs/{}/schedules", ws_id, item_id, jt.as_str())
    } else {
        format!("workspaces/{}/items/{}/jobs/instances", ws_id, item_id)
    };
    let list = ctx.client.get_paginated(Audience::Fabric, &ep, None).await?;
    Ok(Value::Array(list))
}

pub async fn run_status(
    ctx: &FabContext,
    raw_path: &str,
    id: &str,
    schedule: bool,
) -> FabResult<Value> {
    let cwd = ctx.cwd().await;
    let parsed = FabPath::parse(raw_path, &cwd)?;
    let (ws_id, item_id, item_type, _) = ctx.resolve_item_path(&parsed).await?;
    let ep = if schedule {
        let jt = item_type.job_type().ok_or_else(|| {
            FabError::new(ErrorCode::NotRunnable, format!("'{}' does not support schedules.", item_type))
        })?;
        format!(
            "workspaces/{}/items/{}/jobs/{}/schedules/{}",
            ws_id,
            item_id,
            jt.as_str(),
            id
        )
    } else {
        format!("workspaces/{}/items/{}/jobs/instances/{}", ws_id, item_id, id)
    };
    ctx.client.get_json(&ep).await
}

pub async fn run_cancel(
    ctx: &FabContext,
    raw_path: &str,
    id: &str,
    wait: bool,
) -> FabResult<Value> {
    let cwd = ctx.cwd().await;
    let parsed = FabPath::parse(raw_path, &cwd)?;
    let (ws_id, item_id, _, _) = ctx.resolve_item_path(&parsed).await?;
    let ep = format!(
        "workspaces/{}/items/{}/jobs/instances/{}/cancel",
        ws_id, item_id, id
    );
    let resp = ctx.client.post_json(&ep, json!({}), wait).await?;
    Ok(json!({"id": id, "status": "Cancelled", "response": resp.body}))
}

#[derive(Debug, Clone, Default)]
pub struct ScheduleOptions {
    pub input: Option<String>,
    pub enabled: Option<bool>,
    pub sch_type: Option<String>,
    pub interval: Option<u64>,
    pub start: Option<String>,
    pub end: Option<String>,
    pub days: Option<String>,
}

fn build_schedule_payload(opts: &ScheduleOptions) -> FabResult<Value> {
    if let Some(ref inp) = opts.input {
        return load_json_input(inp);
    }
    let stype = opts.sch_type.as_deref().unwrap_or("cron");
    let mut cfg_obj = match stype.to_ascii_lowercase().as_str() {
        "cron" => json!({
            "type": "Cron",
            "interval": opts.interval.unwrap_or(60),
            "localTimeZoneId": "UTC"
        }),
        "daily" => json!({
            "type": "Daily",
            "times": ["00:00"],
            "localTimeZoneId": "UTC"
        }),
        "weekly" => {
            let weekdays: Vec<String> = opts
                .days
                .as_deref()
                .unwrap_or("Monday")
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            json!({
                "type": "Weekly",
                "times": ["00:00"],
                "weekdays": weekdays,
                "localTimeZoneId": "UTC"
            })
        }
        other => {
            return Err(FabError::new(
                ErrorCode::InvalidInput,
                format!("Invalid schedule type '{}'. Allowed: cron, daily, weekly", other),
            ));
        }
    };
    if let Some(ref s) = opts.start.as_deref().filter(|s| !s.is_empty()) {
        cfg_obj["startDateTime"] = json!(s);
    }
    if let Some(ref e) = opts.end.as_deref().filter(|s| !s.is_empty()) {
        cfg_obj["endDateTime"] = json!(e);
    }
    Ok(json!({
        "enabled": opts.enabled.unwrap_or(true),
        "configuration": cfg_obj
    }))
}

pub async fn run_sch(
    ctx: &FabContext,
    raw_path: &str,
    opts: &ScheduleOptions,
) -> FabResult<Value> {
    let cwd = ctx.cwd().await;
    let parsed = FabPath::parse(raw_path, &cwd)?;
    let (ws_id, item_id, item_type, _) = ctx.resolve_item_path(&parsed).await?;
    let jt = item_type.job_type().ok_or_else(|| {
        FabError::new(ErrorCode::NotRunnable, format!("'{}' does not support schedules.", item_type))
    })?;
    let body = build_schedule_payload(opts)?;
    let ep = format!(
        "workspaces/{}/items/{}/jobs/{}/schedules",
        ws_id,
        item_id,
        jt.as_str()
    );
    Ok(ctx.client.post_json(&ep, body, false).await?.body)
}

pub async fn run_update(
    ctx: &FabContext,
    raw_path: &str,
    id: &str,
    opts: &ScheduleOptions,
) -> FabResult<Value> {
    let cwd = ctx.cwd().await;
    let parsed = FabPath::parse(raw_path, &cwd)?;
    let (ws_id, item_id, item_type, _) = ctx.resolve_item_path(&parsed).await?;
    let jt = item_type.job_type().ok_or_else(|| {
        FabError::new(ErrorCode::NotRunnable, format!("'{}' does not support schedules.", item_type))
    })?;
    let body = build_schedule_payload(opts)?;
    let ep = format!(
        "workspaces/{}/items/{}/jobs/{}/schedules/{}",
        ws_id,
        item_id,
        jt.as_str(),
        id
    );
    Ok(ctx.client.patch_json(&ep, body).await?.body)
}

pub async fn run_rm(ctx: &FabContext, raw_path: &str, id: &str) -> FabResult<Value> {
    let cwd = ctx.cwd().await;
    let parsed = FabPath::parse(raw_path, &cwd)?;
    let (ws_id, item_id, item_type, _) = ctx.resolve_item_path(&parsed).await?;
    let jt = item_type.job_type().ok_or_else(|| {
        FabError::new(ErrorCode::NotRunnable, format!("'{}' does not support schedules.", item_type))
    })?;
    let ep = format!(
        "workspaces/{}/items/{}/jobs/{}/schedules/{}",
        ws_id,
        item_id,
        jt.as_str(),
        id
    );
    ctx.client.delete(&ep).await?;
    Ok(json!({"deleted_schedule": id}))
}

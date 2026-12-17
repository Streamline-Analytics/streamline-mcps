//! Raw authenticated `api` command matching `microsoft/fabric-cli` `v1.9.0`.

use crate::auth::Audience;
use crate::error::{ErrorCode, FabError, FabResult};
use crate::ops::{load_json_input, FabContext};
use crate::query::{apply_jmespath, parse_kv_params};
use reqwest::Method;
use serde_json::{json, Value};
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct ApiOptions {
    pub method: String,
    pub input: Option<String>,
    pub audience: Option<String>,
    pub params: Vec<String>,
    pub headers: Vec<String>,
    pub query: Option<String>,
    pub show_headers: bool,
    pub allow_file_input: bool,
}

impl Default for ApiOptions {
    fn default() -> Self {
        Self {
            method: "get".to_string(),
            input: None,
            audience: None,
            params: Vec::new(),
            headers: Vec::new(),
            query: None,
            show_headers: false,
            allow_file_input: true,
        }
    }
}

pub async fn request(ctx: &FabContext, endpoint: &str, opts: &ApiOptions) -> FabResult<Value> {
    let audience = match &opts.audience {
        Some(a) => Audience::from_str_ci(a)?,
        None => Audience::Fabric,
    };
    let method = match opts.method.to_ascii_lowercase().as_str() {
        "get" => Method::GET,
        "post" => Method::POST,
        "put" => Method::PUT,
        "patch" => Method::PATCH,
        "delete" => Method::DELETE,
        other => {
            return Err(FabError::new(
                ErrorCode::InvalidInput,
                format!("Unsupported HTTP method '{}'. Allowed: get, post, put, patch, delete", other),
            ));
        }
    };

    let body = match &opts.input {
        Some(raw) if opts.allow_file_input => Some(load_json_input(raw)?),
        Some(raw) => Some(serde_json::from_str(raw.trim()).map_err(|e| {
            FabError::new(
                ErrorCode::InvalidJson,
                format!("Inline JSON required for API input: {}", e),
            )
        })?),
        None => None,
    };

    let query_map = parse_kv_params(&opts.params)?;
    let query_pairs: Vec<(String, String)> = query_map
        .into_iter()
        .map(|(k, v)| {
            let s = match v {
                Value::String(s) => s,
                other => other.to_string(),
            };
            (k, s)
        })
        .collect();

    let mut hdr_map = HashMap::new();
    for h in &opts.headers {
        let p = h.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((k, v)) = p.split_once(':').or_else(|| p.split_once('=')) {
            hdr_map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }

    let resp = ctx
        .client
        .request(
            audience,
            method,
            endpoint,
            if query_pairs.is_empty() { None } else { Some(&query_pairs) },
            body,
            if hdr_map.is_empty() { None } else { Some(&hdr_map) },
            false,
        )
        .await?;

    let mut out = if opts.show_headers {
        json!({
            "status_code": resp.status,
            "headers": resp.headers,
            "text": resp.body
        })
    } else if resp.status == 202 {
        let mut lro_hdrs = serde_json::Map::new();
        for k in ["location", "x-ms-operation-id", "retry-after"] {
            if let Some(v) = resp.headers.get(k) {
                lro_hdrs.insert(k.to_string(), json!(v));
            }
        }
        json!({
            "status_code": resp.status,
            "headers": lro_hdrs,
            "text": resp.body
        })
    } else {
        json!({
            "status_code": resp.status,
            "text": resp.body
        })
    };

    if let Some(ref q) = opts.query {
        out = apply_jmespath(&out, q)?;
    }
    Ok(out)
}

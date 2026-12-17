//! Async REST client for Fabric v1, Power BI v1.0, OneLake DFS (ADLS Gen2), and Azure ARM.
//!
//! Includes automatic:
//! - Continuation-token pagination (`continuationToken` / `continuationUri` / `@odata.nextLink`)
//! - Long-Running Operation (LRO) polling (`202 Accepted` + `Location` / `x-ms-operation-id` + `Retry-After`)
//! - HTTP `429 Too Many Requests` / `502`/`503`/`504` backoff retries
//! - SSRF-safe endpoint hostname validation for `FAB_API_ENDPOINT_*` env overrides

use crate::auth::{Audience, AuthManager};
use crate::error::{ErrorCode, FabError, FabResult};
use reqwest::{header::HeaderMap, Client, Method, StatusCode};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Endpoints {
    pub fabric: String,
    pub powerbi: String,
    pub onelake: String,
    pub azure: String,
}

impl Endpoints {
    pub fn from_env() -> FabResult<Self> {
        let fabric_host = validate_endpoint_env("FAB_API_ENDPOINT_FABRIC", "api.fabric.microsoft.com")?;
        let pbi_host = validate_endpoint_env("FAB_API_ENDPOINT_POWER_BI", "api.powerbi.com")?;
        let onelake_host =
            validate_endpoint_env("FAB_API_ENDPOINT_ONELAKE", "onelake.dfs.fabric.microsoft.com")?;
        let azure_host = validate_endpoint_env("FAB_API_ENDPOINT_AZURE", "management.azure.com")?;
        Ok(Self {
            fabric: format!("https://{}/v1", fabric_host),
            powerbi: format!("https://{}/v1.0/myorg", pbi_host),
            onelake: format!("https://{}", onelake_host),
            azure: format!("https://{}", azure_host),
        })
    }

    pub fn base_for(&self, audience: Audience) -> &str {
        match audience {
            Audience::Fabric => &self.fabric,
            Audience::PowerBi => &self.powerbi,
            Audience::Storage => &self.onelake,
            Audience::Azure => &self.azure,
        }
    }
}

fn validate_endpoint_env(var: &str, default_host: &str) -> FabResult<String> {
    let host = match std::env::var(var) {
        Ok(v) if !v.trim().is_empty() => v.trim().to_string(),
        _ => return Ok(default_host.to_string()),
    };
    if host.is_empty()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
    {
        return Err(FabError::new(
            ErrorCode::InvalidHostname,
            format!("Invalid hostname in {}: '{}'", var, host),
        ));
    }
    let parsed = url::Url::parse(&format!("https://{}", host)).map_err(|_| {
        FabError::new(
            ErrorCode::InvalidHostname,
            format!("Malformed hostname in {}: '{}'", var, host),
        )
    })?;
    let canonical = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    let allowed_suffixes = [
        ".microsoft.com",
        ".fabric.microsoft.com",
        ".powerbi.com",
        ".azure.com",
        ".usgovcloudapi.net",
        ".chinacloudapi.cn",
    ];
    if !allowed_suffixes.iter().any(|s| canonical.ends_with(s)) {
        return Err(FabError::new(
            ErrorCode::InvalidHostname,
            format!(
                "Refusing untrusted endpoint host '{}' in {} (must be a Microsoft/Azure domain).",
                host, var
            ),
        ));
    }
    Ok(canonical)
}

#[derive(Debug, Clone)]
pub struct ApiResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Value,
    pub raw_text: String,
}

#[derive(Clone)]
pub struct FabricClient {
    http: Client,
    auth: Arc<AuthManager>,
    pub endpoints: Endpoints,
    pub debug: bool,
}

impl FabricClient {
    pub fn new(auth: Arc<AuthManager>, debug: bool) -> FabResult<Self> {
        let endpoints = Endpoints::from_env()?;
        Self::with_endpoints(auth, endpoints, debug)
    }

    pub fn with_endpoints(
        auth: Arc<AuthManager>,
        endpoints: Endpoints,
        debug: bool,
    ) -> FabResult<Self> {
        let http = Client::builder()
            .user_agent(format!("streamline-fab/{}", env!("CARGO_PKG_VERSION")))
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(120))
            .build()
            .map_err(|e| FabError::new(ErrorCode::UnexpectedError, format!("HTTP build error: {}", e)))?;
        Ok(Self {
            http,
            auth,
            endpoints,
            debug,
        })
    }

    pub fn auth(&self) -> &AuthManager {
        &self.auth
    }

    /// Execute an authenticated HTTP request with 429/5xx retries and optional LRO polling.
    #[allow(clippy::too_many_arguments)]
    pub async fn request(
        &self,
        audience: Audience,
        method: Method,
        path_or_url: &str,
        query: Option<&[(String, String)]>,
        body: Option<Value>,
        extra_headers: Option<&HashMap<String, String>>,
        wait_lro: bool,
    ) -> FabResult<ApiResponse> {
        let full_url = self.build_url(audience, path_or_url)?;
        let resp = self
            .send_with_retry(audience, method, &full_url, query, body, extra_headers)
            .await?;

        if wait_lro && resp.status == 202 {
            return self.poll_lro(audience, &resp).await;
        }
        Ok(resp)
    }

    /// GET a paginated Fabric/PBI collection (`value: [...]`) following all continuation tokens.
    pub async fn get_paginated(
        &self,
        audience: Audience,
        path: &str,
        query: Option<&[(String, String)]>,
    ) -> FabResult<Vec<Value>> {
        let mut all_items = Vec::new();
        let mut next_url = self.build_url(audience, path)?;
        let mut first = true;
        let mut pages = 0usize;

        loop {
            pages += 1;
            if pages > 500 {
                return Err(FabError::new(
                    ErrorCode::MaxRetriesExceeded,
                    "Exceeded maximum pagination depth (500 pages).",
                ));
            }
            let resp = self
                .send_with_retry(
                    audience,
                    Method::GET,
                    &next_url,
                    if first { query } else { None },
                    None,
                    None,
                )
                .await?;
            first = false;

            if let Some(arr) = resp.body.get("value").and_then(|v| v.as_array()) {
                all_items.extend(arr.iter().cloned());
            } else if let Some(arr) = resp.body.as_array() {
                all_items.extend(arr.iter().cloned());
            } else if resp.body.is_object() && !resp.body.as_object().unwrap().is_empty() {
                all_items.push(resp.body.clone());
            }

            if let Some(uri) = resp
                .body
                .get("continuationUri")
                .or_else(|| resp.body.get("nextLink"))
                .or_else(|| resp.body.get("@odata.nextLink"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                next_url = self.validate_follow_url(audience, uri)?;
                continue;
            }
            if let Some(tok) = resp
                .body
                .get("continuationToken")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                let mut u = url::Url::parse(&self.build_url(audience, path)?)
                    .map_err(|e| FabError::new(ErrorCode::InvalidPath, e.to_string()))?;
                if let Some(q) = query {
                    for (k, v) in q {
                        u.query_pairs_mut().append_pair(k, v);
                    }
                }
                u.query_pairs_mut().append_pair("continuationToken", tok);
                next_url = u.to_string();
                continue;
            }
            break;
        }

        Ok(all_items)
    }

    /// Convenience JSON GET against Fabric v1.
    pub async fn get_json(&self, path: &str) -> FabResult<Value> {
        Ok(self
            .request(Audience::Fabric, Method::GET, path, None, None, None, false)
            .await?
            .body)
    }

    /// Convenience JSON POST against Fabric v1 (with LRO wait).
    pub async fn post_json(&self, path: &str, body: Value, wait_lro: bool) -> FabResult<ApiResponse> {
        self.request(
            Audience::Fabric,
            Method::POST,
            path,
            None,
            Some(body),
            None,
            wait_lro,
        )
        .await
    }

    /// Convenience JSON PATCH against Fabric v1.
    pub async fn patch_json(&self, path: &str, body: Value) -> FabResult<ApiResponse> {
        self.request(
            Audience::Fabric,
            Method::PATCH,
            path,
            None,
            Some(body),
            None,
            true,
        )
        .await
    }

    /// Convenience DELETE against Fabric v1.
    pub async fn delete(&self, path: &str) -> FabResult<ApiResponse> {
        self.request(Audience::Fabric, Method::DELETE, path, None, None, None, true)
            .await
    }

    /// Raw binary request against OneLake DFS (ADLS Gen2 REST API) with safe segment percent-encoding and 429/5xx retries.
    pub async fn onelake_request(
        &self,
        method: Method,
        rel_path: &str,
        query: &[(&str, &str)],
        body: Option<Vec<u8>>,
        extra_headers: Option<&[(&str, &str)]>,
    ) -> FabResult<(u16, HashMap<String, String>, Vec<u8>)> {
        let mut u = url::Url::parse(self.endpoints.onelake.trim_end_matches('/'))
            .map_err(|e| FabError::new(ErrorCode::InvalidPath, e.to_string()))?;
        {
            let mut segs = u.path_segments_mut().map_err(|_| {
                FabError::new(ErrorCode::InvalidPath, "OneLake base URL cannot be a base")
            })?;
            for seg in rel_path.replace('\\', "/").split('/') {
                if seg.is_empty() {
                    continue;
                }
                if seg == "." || seg == ".." {
                    return Err(FabError::new(
                        ErrorCode::InvalidPath,
                        format!("Refusing path traversal segment '{}' in OneLake path", seg),
                    ));
                }
                segs.push(seg);
            }
        }
        for (k, v) in query {
            u.query_pairs_mut().append_pair(k, v);
        }

        let max_attempts = 5u32;
        for attempt in 1..=max_attempts {
            let token = self.auth.get_token(Audience::Storage).await?;
            let mut req = self.http.request(method.clone(), u.clone()).bearer_auth(token);
            if let Some(hdrs) = extra_headers {
                for (k, v) in hdrs {
                    req = req.header(*k, *v);
                }
            }
            if let Some(ref bytes) = body {
                req = req.body(bytes.clone());
            }
            let resp = req.send().await.map_err(|e| {
                FabError::new(
                    ErrorCode::UnexpectedError,
                    format!("OneLake HTTP error: {}", e),
                )
            })?;
            let status = resp.status();
            let headers = headers_to_map(resp.headers());
            let bytes = resp.bytes().await.unwrap_or_default().to_vec();
            if (status == StatusCode::TOO_MANY_REQUESTS || matches!(status.as_u16(), 502..=504))
                && attempt < max_attempts
            {
                let wait = headers
                    .get("retry-after")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(2u64.pow(attempt - 1))
                    .clamp(1, 60);
                tokio::time::sleep(Duration::from_secs(wait)).await;
                continue;
            }
            if status.as_u16() >= 400 {
                let text = String::from_utf8_lossy(&bytes);
                return Err(FabError::from_http(status.as_u16(), &text));
            }
            return Ok((status.as_u16(), headers, bytes));
        }
        Err(FabError::new(
            ErrorCode::MaxRetriesExceeded,
            "OneLake request exceeded maximum retries.",
        ))
    }

    async fn poll_lro(&self, audience: Audience, initial: &ApiResponse) -> FabResult<ApiResponse> {
        let mut poll_url = initial
            .headers
            .get("location")
            .cloned()
            .or_else(|| {
                initial.headers.get("x-ms-operation-id").map(|op_id| {
                    format!(
                        "{}/operations/{}",
                        self.endpoints.base_for(audience).trim_end_matches('/'),
                        op_id
                    )
                })
            });

        let Some(mut url_str) = poll_url.take() else {
            return Ok(initial.clone());
        };
        url_str = self.validate_follow_url(audience, &url_str)?;

        let mut delay_secs: u64 = initial
            .headers
            .get("retry-after")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(2)
            .clamp(1, 30);

        for _ in 0..180 {
            tokio::time::sleep(Duration::from_secs(delay_secs)).await;
            let poll_resp = self
                .send_with_retry(audience, Method::GET, &url_str, None, None, None)
                .await?;

            // Some LRO endpoints return the final resource directly with 200 and no `status` field
            let op_status = poll_resp
                .body
                .get("status")
                .and_then(|s| s.as_str())
                .unwrap_or("");

            match op_status {
                "Succeeded" | "Completed" => {
                    if let Some(res_loc) = poll_resp.headers.get("location") {
                        let validated = self.validate_follow_url(audience, res_loc)?;
                        if validated != url_str {
                            return self
                                .send_with_retry(audience, Method::GET, &validated, None, None, None)
                                .await;
                        }
                    }
                    // Fabric /operations/{id} exposes /operations/{id}/result when present
                    if url_str.contains("/operations/") && !url_str.ends_with("/result") {
                        let res_url = format!("{}/result", url_str.trim_end_matches('/'));
                        if let Ok(final_resp) = self
                            .send_with_retry(audience, Method::GET, &res_url, None, None, None)
                            .await
                        {
                            return Ok(final_resp);
                        }
                    }
                    return Ok(poll_resp);
                }
                "Failed" => {
                    let msg = poll_resp
                        .body
                        .get("error")
                        .and_then(|e| e.get("message"))
                        .and_then(|s| s.as_str())
                        .unwrap_or("Long-running operation failed");
                    return Err(FabError::new(ErrorCode::LongRunningOperationFailed, msg));
                }
                "Cancelled" | "Canceled" => {
                    return Err(FabError::new(
                        ErrorCode::LongRunningOperationCancelled,
                        "Long-running operation was cancelled.",
                    ));
                }
                "Running" | "NotStarted" | "InProgress" | "Undefined" => {
                    delay_secs = poll_resp
                        .headers
                        .get("retry-after")
                        .and_then(|v| v.parse::<u64>().ok())
                        .unwrap_or(2)
                        .clamp(1, 30);
                }
                _ => {
                    return Ok(poll_resp);
                }
            }
        }
        Err(FabError::new(
            ErrorCode::MaxRetriesExceeded,
            "Timed out waiting for Fabric long-running operation.",
        ))
    }

    async fn send_with_retry(
        &self,
        audience: Audience,
        method: Method,
        full_url: &str,
        query: Option<&[(String, String)]>,
        body: Option<Value>,
        extra_headers: Option<&HashMap<String, String>>,
    ) -> FabResult<ApiResponse> {
        let max_attempts = 5u32;
        for attempt in 1..=max_attempts {
            let token = self.auth.get_token(audience).await?;
            let mut req = self.http.request(method.clone(), full_url).bearer_auth(token);
            if let Some(q) = query {
                req = req.query(q);
            }
            if let Some(hdrs) = extra_headers {
                for (k, v) in hdrs {
                    req = req.header(k.as_str(), v.as_str());
                }
            }
            if let Some(ref b) = body {
                req = req.json(b);
            }
            if self.debug {
                let redacted = full_url.split('?').next().unwrap_or(full_url);
                eprintln!("[debug] {} {}", method, redacted);
            }

            let resp = req.send().await.map_err(|e| {
                FabError::new(ErrorCode::UnexpectedError, format!("HTTP request failed: {}", e))
            })?;
            let status = resp.status();
            let headers = headers_to_map(resp.headers());
            let text = resp.text().await.unwrap_or_default();

            if (status == StatusCode::TOO_MANY_REQUESTS || matches!(status.as_u16(), 502..=504))
                && attempt < max_attempts
            {
                let wait = headers
                    .get("retry-after")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(2u64.pow(attempt - 1))
                    .clamp(1, 60);
                tokio::time::sleep(Duration::from_secs(wait)).await;
                continue;
            }

            if status.as_u16() >= 400 {
                return Err(FabError::from_http(status.as_u16(), &text));
            }

            let parsed_body = if text.trim().is_empty() {
                json!({})
            } else {
                serde_json::from_str(&text).unwrap_or_else(|_| Value::String(text.clone()))
            };
            return Ok(ApiResponse {
                status: status.as_u16(),
                headers,
                body: parsed_body,
                raw_text: text,
            });
        }
        Err(FabError::new(
            ErrorCode::MaxRetriesExceeded,
            "HTTP request exceeded maximum retries.",
        ))
    }

    fn build_url(&self, audience: Audience, path_or_url: &str) -> FabResult<String> {
        let trimmed = path_or_url.trim();
        if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
            return self.validate_follow_url(audience, trimmed);
        }
        let base = self.endpoints.base_for(audience).trim_end_matches('/');
        let rel = trimmed.trim_start_matches('/');
        Ok(format!("{}/{}", base, rel))
    }

    fn validate_follow_url(&self, audience: Audience, candidate: &str) -> FabResult<String> {
        let parsed = url::Url::parse(candidate).map_err(|_| {
            FabError::new(ErrorCode::InvalidPath, format!("Malformed URL '{}'", candidate))
        })?;
        let expected_base = url::Url::parse(self.endpoints.base_for(audience))
            .map_err(|_| FabError::new(ErrorCode::InvalidHostname, "Invalid base URL"))?;

        let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
        let expected_host = expected_base.host_str().unwrap_or("").to_ascii_lowercase();

        // Allow exact base host OR official Microsoft regional cluster hosts for LRO/pagination
        // (e.g. `wabi-australia-southeast-b-primary-redirect.analysis.windows.net` returned on 202 Location).
        let host_allowed = host == expected_host
            || (parsed.scheme() == "https"
                && match audience {
                    Audience::Fabric | Audience::PowerBi => {
                        host.ends_with(".fabric.microsoft.com")
                            || host.ends_with(".powerbi.com")
                            || host.ends_with(".analysis.windows.net")
                    }
                    Audience::Storage => {
                        host.ends_with(".dfs.fabric.microsoft.com")
                            || host.ends_with(".blob.core.windows.net")
                    }
                    Audience::Azure => {
                        host == "management.azure.com" || host.ends_with(".management.azure.com")
                    }
                });

        if parsed.scheme() != expected_base.scheme()
            || !host_allowed
            || parsed.port_or_known_default() != expected_base.port_or_known_default()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return Err(FabError::new(
                ErrorCode::InvalidHostname,
                format!(
                    "Refusing cross-origin or scheme-downgraded URL '{}' (expected {}://{:?})",
                    candidate,
                    expected_base.scheme(),
                    expected_base.host_str()
                ),
            ));
        }
        Ok(parsed.to_string())
    }
}

fn headers_to_map(headers: &HeaderMap) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for (k, v) in headers {
        if let Ok(s) = v.to_str() {
            map.insert(k.as_str().to_ascii_lowercase(), s.to_string());
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn client_handles_pagination_and_lro_polling() {
        let server = MockServer::start().await;
        let base = server.uri();

        Mock::given(method("GET"))
            .and(path("/v1/workspaces"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [{"id": "ws-1", "displayName": "Alpha"}],
                "continuationUri": format!("{}/v1/workspaces_page2", base)
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/v1/workspaces_page2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [{"id": "ws-2", "displayName": "Beta"}]
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/v1/workspaces/ws-1/items"))
            .respond_with(
                ResponseTemplate::new(202)
                    .insert_header("location", format!("{}/v1/operations/op-1", base))
                    .insert_header("retry-after", "1"),
            )
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/v1/operations/op-1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "status": "Succeeded"
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/v1/operations/op-1/result"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "item-99",
                "displayName": "Created"
            })))
            .mount(&server)
            .await;

        let endpoints = Endpoints {
            fabric: format!("{}/v1", base),
            powerbi: format!("{}/v1.0/myorg", base),
            onelake: base.clone(),
            azure: base,
        };
        let auth = Arc::new(AuthManager::with_static_token("test-token"));
        let client = FabricClient::with_endpoints(auth, endpoints, false).unwrap();

        let workspaces = client.get_paginated(Audience::Fabric, "workspaces", None).await.unwrap();
        assert_eq!(workspaces.len(), 2);
        assert_eq!(workspaces[1]["displayName"], "Beta");

        let created = client
            .post_json("workspaces/ws-1/items", json!({"displayName": "Created"}), true)
            .await
            .unwrap();
        assert_eq!(created.body["id"], "item-99");
    }
}

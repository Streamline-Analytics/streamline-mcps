//! Pure-Rust Fabric IQ MCP stdio↔HTTPS+SSE proxy (`streamline-fab fabriciq-mcp`).
//!
//! Replaces static bearer tokens and Python proxies with automatic, transparent Entra ID
//! Power BI token refresh via `streamline-fab-core`'s `AuthManager` (Keychain / PKCE / `az.cmd`).

use serde_json::{json, Value};
use std::sync::Arc;
use streamline_fab_core::auth::Audience;
use streamline_fab_core::ops::FabContext;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Mutex;

pub const DEFAULT_FABRICIQ_URL: &str =
    "https://api.fabric.microsoft.com/v1/mcp/fabricaihub/integrations/m365";
pub const DEFAULT_FABRICIQ_VARIANTS: &str = "Fabric.Routing.PowerBIDataExploration";

pub async fn run_fabriciq_proxy(
    ctx: Arc<FabContext>,
    endpoint_url: String,
    variants: String,
) -> Result<(), String> {
    validate_fabriciq_url(&endpoint_url)?;

    let http = reqwest::Client::builder()
        .user_agent(format!("streamline-fab/{}", env!("CARGO_PKG_VERSION")))
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(300))
        .build()
        .map_err(|e| format!("Failed building HTTP client: {}", e))?;

    let stdin = tokio::io::stdin();
    let stdout = Arc::new(Mutex::new(tokio::io::stdout()));
    let mut lines = BufReader::new(stdin).lines();

    while let Ok(Some(line)) = lines.next_line().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let message: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => continue,
        };

        let ctx_c = Arc::clone(&ctx);
        let http_c = http.clone();
        let out_c = Arc::clone(&stdout);
        let url_c = endpoint_url.clone();
        let variants_c = variants.clone();

        tokio::spawn(async move {
            let req_id = message.get("id").cloned();
            match forward_once(&ctx_c, &http_c, &url_c, &variants_c, &message).await {
                Ok(payloads) => {
                    for p in payloads {
                        let _ = write_json_line(&out_c, &p).await;
                    }
                }
                Err(detail) => {
                    eprintln!("streamline-fab fabriciq-mcp: {}", detail);
                    if let Some(id) = req_id {
                        let err = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {"code": -32603, "message": format!("FabricIQ proxy error: {}", detail)}
                        });
                        let _ = write_json_line(&out_c, &err).await;
                    }
                }
            }
        });
    }
    Ok(())
}

async fn forward_once(
    ctx: &FabContext,
    http: &reqwest::Client,
    url: &str,
    variants: &str,
    message: &Value,
) -> Result<Vec<Value>, String> {
    let token = ctx
        .client
        .auth()
        .get_token(Audience::PowerBi)
        .await
        .map_err(|e| e.to_string())?;

    let resp = http
        .post(url)
        .bearer_auth(&token)
        .header("X-VARIANTS", variants)
        .header("Accept", "application/json, text/event-stream")
        .json(message)
        .send()
        .await
        .map_err(|e| format!("HTTP send error: {}", e))?;

    let status = resp.status().as_u16();
    let body = resp.text().await.unwrap_or_default();
    if status >= 400 {
        let preview: String = body.chars().take(400).collect();
        return Err(format!("HTTP {}: {}", status, preview));
    }
    Ok(parse_sse_or_json(&body))
}

fn parse_sse_or_json(body: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let mut saw_data_prefix = false;
    for line in body.lines() {
        if let Some(chunk) = line.strip_prefix("data:") {
            saw_data_prefix = true;
            let trimmed = chunk.trim();
            if !trimmed.is_empty() && trimmed != "[DONE]" {
                if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
                    out.push(v);
                }
            }
        }
    }
    if !saw_data_prefix && !body.trim().is_empty() {
        if let Ok(v) = serde_json::from_str::<Value>(body) {
            out.push(v);
        }
    }
    out
}

fn validate_fabriciq_url(raw: &str) -> Result<(), String> {
    let parsed = url::Url::parse(raw).map_err(|e| format!("Invalid FabricIQ URL: {}", e))?;
    if parsed.scheme() != "https" {
        return Err("Refusing non-HTTPS FabricIQ endpoint URL.".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Refusing FabricIQ URL with embedded credentials.".to_string());
    }
    let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    if !host.ends_with(".fabric.microsoft.com") {
        return Err(format!(
            "Refusing untrusted FabricIQ host '{}' (must be *.fabric.microsoft.com).",
            host
        ));
    }
    Ok(())
}

async fn write_json_line(
    stdout: &Arc<Mutex<tokio::io::Stdout>>,
    val: &Value,
) -> Result<(), String> {
    let mut s = serde_json::to_string(val).map_err(|e| e.to_string())?;
    s.push('\n');
    let mut guard = stdout.lock().await;
    guard.write_all(s.as_bytes()).await.map_err(|e| e.to_string())?;
    guard.flush().await.map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sse_and_plain_json_responses() {
        let sse = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\ndata: [DONE]\n";
        let res = parse_sse_or_json(sse);
        assert_eq!(res.len(), 1);
        assert_eq!(res[0]["id"], 1);

        let plain = r#"{"jsonrpc":"2.0","id":2,"result":{"ok":true}}"#;
        let res2 = parse_sse_or_json(plain);
        assert_eq!(res2.len(), 1);
        assert_eq!(res2[0]["result"]["ok"], true);
    }

    #[test]
    fn validates_fabriciq_url_strictly() {
        assert!(validate_fabriciq_url(DEFAULT_FABRICIQ_URL).is_ok());
        assert!(validate_fabriciq_url("http://api.fabric.microsoft.com/v1/mcp").is_err());
        assert!(validate_fabriciq_url("https://evil.example/mcp").is_err());
    }
}

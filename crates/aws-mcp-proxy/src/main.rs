//! Pure-Rust AWS SigV4 stdio ↔ HTTPS+SSE MCP proxy (`aws-mcp-proxy`).
//!
//! Drop-in replacement for `uvx mcp-proxy-for-aws` with <5ms cold start, zero Python/botocore,
//! concurrent JSON-RPC forwarding, strict AWS endpoint allowlisting, and full AWS Signature V4
//! signing (env vars, `~/.aws/credentials`, or `aws configure export-credentials --format process`).

use anyhow::{bail, Result};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use clap::Parser;
use hmac::{Hmac, Mac};
use reqwest::Client;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::Mutex;

const MAX_RESP_BYTES: usize = 10 * 1024 * 1024;

type HmacSha256 = Hmac<Sha256>;

#[derive(Parser, Debug)]
#[command(name = "aws-mcp-proxy", version, about = "Pure-Rust AWS SigV4 stdio MCP proxy")]
struct Cli {
    /// AWS MCP HTTPS endpoint URL (e.g. https://aws-mcp.us-east-1.api.aws/mcp)
    endpoint: String,

    /// AWS region (defaults to AWS_REGION or inferred from endpoint host, else us-east-1)
    #[arg(long, env = "AWS_REGION")]
    region: Option<String>,

    /// AWS SigV4 service name
    #[arg(long, default_value = "aws-mcp")]
    service: String,

    /// AWS CLI profile name
    #[arg(long, env = "AWS_PROFILE")]
    profile: Option<String>,

    /// Skip AWS SigV4 request signing (matches mcp-proxy-for-aws --skip-auth)
    #[arg(long = "skip-auth")]
    skip_auth: bool,

    /// Also allow *.amazonaws.com endpoints in addition to *.api.aws
    #[arg(long = "allow-amazonaws")]
    allow_amazonaws: bool,
}

#[derive(Clone)]
struct AwsCreds {
    access_key: String,
    secret_key: String,
    session_token: Option<String>,
    expires_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
struct ExportedCreds {
    #[serde(rename = "AccessKeyId")]
    access_key_id: String,
    #[serde(rename = "SecretAccessKey")]
    secret_access_key: String,
    #[serde(rename = "SessionToken")]
    session_token: Option<String>,
    #[serde(rename = "Expiration")]
    expiration: Option<String>,
}

fn validate_aws_endpoint(raw: &str, allow_amazonaws: bool) -> Result<url::Url> {
    let parsed = url::Url::parse(raw)?;
    if parsed.scheme() != "https" {
        bail!("Refusing non-HTTPS AWS MCP endpoint '{}'", raw);
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("Refusing endpoint URL with embedded credentials");
    }
    let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    let allowed = host.ends_with(".api.aws")
        || (allow_amazonaws && host.ends_with(".amazonaws.com"));
    if !allowed {
        bail!(
            "Refusing untrusted host '{}' (must end with .api.aws; pass --allow-amazonaws for .amazonaws.com)",
            host
        );
    }
    Ok(parsed)
}

fn infer_region(url: &url::Url, explicit: Option<String>) -> String {
    if let Some(r) = explicit.filter(|s| !s.trim().is_empty()) {
        return r;
    }
    if let Some(host) = url.host_str() {
        for part in host.split('.') {
            if (part.starts_with("us-")
                || part.starts_with("eu-")
                || part.starts_with("ap-")
                || part.starts_with("ca-")
                || part.starts_with("sa-")
                || part.starts_with("me-")
                || part.starts_with("af-"))
                && part.len() >= 9
            {
                return part.to_string();
            }
        }
    }
    "us-east-1".to_string()
}

fn candidate_aws_bins() -> Vec<PathBuf> {
    let mut bins = Vec::new();
    if cfg!(target_os = "windows") {
        bins.push(PathBuf::from(r"C:\Program Files\Amazon\AWSCLIV2\aws.exe"));
        if let Some(path_var) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path_var) {
                if dir.is_absolute() {
                    let cand = dir.join("aws.exe");
                    if cand.is_file() && !bins.contains(&cand) {
                        bins.push(cand);
                    }
                }
            }
        }
    } else {
        for p in ["/opt/homebrew/bin/aws", "/usr/local/bin/aws", "/usr/bin/aws"] {
            bins.push(PathBuf::from(p));
        }
        if let Some(path_var) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path_var) {
                if dir.is_absolute() {
                    let cand = dir.join("aws");
                    if cand.is_file() && !bins.contains(&cand) {
                        bins.push(cand);
                    }
                }
            }
        }
    }
    bins
}

async fn load_aws_credentials(
    profile: Option<&str>,
    cache: &Arc<Mutex<Option<AwsCreds>>>,
) -> Result<AwsCreds> {
    if let (Ok(ak), Ok(sk)) = (
        std::env::var("AWS_ACCESS_KEY_ID"),
        std::env::var("AWS_SECRET_ACCESS_KEY"),
    ) {
        if !ak.trim().is_empty() && !sk.trim().is_empty() {
            return Ok(AwsCreds {
                access_key: ak.trim().to_string(),
                secret_key: sk.trim().to_string(),
                session_token: std::env::var("AWS_SESSION_TOKEN")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
                expires_at: None,
            });
        }
    }

    let mut guard = cache.lock().await;
    if let Some(ref cached) = *guard {
        let still_valid = cached
            .expires_at
            .map(|exp| exp > Utc::now() + ChronoDuration::seconds(60))
            .unwrap_or(true);
        if still_valid {
            return Ok(cached.clone());
        }
    }

    // Use `aws configure export-credentials --format process` (handles SSO cache, assume-role, profiles)
    let mut args = vec!["configure", "export-credentials", "--format", "process"];
    let prof_owned;
    if let Some(p) = profile.filter(|s| !s.trim().is_empty()) {
        if !p
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            bail!("Invalid AWS profile name '{}'", p);
        }
        prof_owned = p.to_string();
        args.push("--profile");
        args.push(&prof_owned);
    }

    let mut last_err = String::from("aws CLI binary not found");
    for bin in candidate_aws_bins() {
        let mut cmd = Command::new(&bin);
        cmd.args(&args);
        #[cfg(target_os = "windows")]
        {
            cmd.creation_flags(0x0800_0000);
        }
        match cmd.output().await {
            Ok(out) if out.status.success() => {
                let parsed: ExportedCreds = serde_json::from_slice(&out.stdout)?;
                let expires_at = parsed
                    .expiration
                    .as_deref()
                    .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                    .map(|dt| dt.with_timezone(&Utc))
                    .or_else(|| Some(Utc::now() + ChronoDuration::minutes(5)));
                let creds = AwsCreds {
                    access_key: parsed.access_key_id.trim().to_string(),
                    secret_key: parsed.secret_access_key.trim().to_string(),
                    session_token: parsed
                        .session_token
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty()),
                    expires_at,
                };
                *guard = Some(creds.clone());
                return Ok(creds);
            }
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                bail!("Failed loading AWS credentials (run `aws sso login`): {}", err);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                last_err = e.to_string();
                continue;
            }
            Err(e) => {
                bail!("Failed executing '{}': {}", bin.display(), e);
            }
        }
    }
    bail!("Failed loading AWS credentials (run `aws sso login`): {}", last_err)
}

fn sigv4_uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        let unreserved = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~')
            || (!encode_slash && b == b'/');
        if unreserved {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn canonical_uri_for(url: &url::Url, service: &str) -> String {
    let raw_path = if url.path().is_empty() { "/" } else { url.path() };
    if service == "s3" {
        sigv4_uri_encode(raw_path, false)
    } else {
        // Non-S3 AWS services require double-encoding normalized URI path segments
        let once = sigv4_uri_encode(raw_path, false);
        sigv4_uri_encode(&once, false)
    }
}

fn canonical_query_for(url: &url::Url) -> String {
    let mut pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (sigv4_uri_encode(&k, true), sigv4_uri_encode(&v, true)))
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC key");
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

/// Compute AWS Signature Version 4 headers (`Authorization`, `x-amz-date`, `x-amz-content-sha256`, optional `x-amz-security-token`).
fn sign_sigv4(
    url: &url::Url,
    region: &str,
    service: &str,
    body: &[u8],
    creds: &AwsCreds,
) -> Vec<(String, String)> {
    let now = Utc::now();
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let payload_hash = hex::encode(Sha256::digest(body));
    let host_base = url.host_str().unwrap_or("");
    let host = match url.port() {
        Some(p) if p != 443 => format!("{host_base}:{p}"),
        _ => host_base.to_string(),
    };
    let canonical_uri = canonical_uri_for(url, service);
    let canonical_query = canonical_query_for(url);

    let (canonical_headers, signed_headers) = if let Some(ref tok) = creds.session_token {
        (
            format!(
                "content-type:application/json\nhost:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\nx-amz-security-token:{tok}\n"
            ),
            "content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token",
        )
    } else {
        (
            format!(
                "content-type:application/json\nhost:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
            ),
            "content-type;host;x-amz-content-sha256;x-amz-date",
        )
    };

    let canonical_req = format!(
        "POST\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical_req.as_bytes()))
    );

    let k_date = hmac_sha256(format!("AWS4{}", creds.secret_key).as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let sig = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let auth_header = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={sig}",
        creds.access_key
    );

    let mut out = vec![
        ("Authorization".into(), auth_header),
        ("x-amz-date".into(), amz_date),
        ("x-amz-content-sha256".into(), payload_hash),
    ];
    if let Some(ref tok) = creds.session_token {
        out.push(("x-amz-security-token".into(), tok.clone()));
    }
    out
}

fn parse_sse_or_json(body: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let mut saw_sse = false;
    for line in body.lines() {
        if let Some(rest) = line.strip_prefix("data:") {
            saw_sse = true;
            let trimmed = rest.trim();
            if !trimmed.is_empty() && trimmed != "[DONE]" {
                if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
                    out.push(v);
                }
            }
        }
    }
    if !saw_sse && !body.trim().is_empty() {
        if let Ok(v) = serde_json::from_str::<Value>(body) {
            out.push(v);
        }
    }
    out
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let endpoint = validate_aws_endpoint(&cli.endpoint, cli.allow_amazonaws)?;
    let region = infer_region(&endpoint, cli.region);
    let http = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(format!("streamline-aws-mcp-proxy/{}", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(180))
        .build()?;

    let stdin = tokio::io::stdin();
    let stdout = Arc::new(Mutex::new(tokio::io::stdout()));
    let session_id: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let creds_cache: Arc<Mutex<Option<AwsCreds>>> = Arc::new(Mutex::new(None));
    let mut lines = BufReader::new(stdin).lines();

    while let Ok(Some(line)) = lines.next_line().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let msg: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => continue,
        };

        let endpoint_c = endpoint.clone();
        let region_c = region.clone();
        let service_c = cli.service.clone();
        let profile_c = cli.profile.clone();
        let skip_auth = cli.skip_auth;
        let http_c = http.clone();
        let out_c = Arc::clone(&stdout);
        let sess_c = Arc::clone(&session_id);
        let creds_c = Arc::clone(&creds_cache);

        tokio::spawn(async move {
            let req_id = msg.get("id").cloned();
            let body_bytes = match serde_json::to_vec(&msg) {
                Ok(b) => b,
                Err(_) => return,
            };

            let mut req = http_c
                .post(endpoint_c.clone())
                .header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream");

            if let Some(sid) = sess_c.lock().await.clone() {
                req = req.header("Mcp-Session-Id", sid);
            }

            if !skip_auth {
                match load_aws_credentials(profile_c.as_deref(), &creds_c).await {
                    Ok(creds) => {
                        for (k, v) in sign_sigv4(&endpoint_c, &region_c, &service_c, &body_bytes, &creds) {
                            req = req.header(&k, &v);
                        }
                    }
                    Err(e) => {
                        if let Some(id) = req_id {
                            let err = json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": {"code": -32603, "message": format!("AWS auth error: {e}")}
                            });
                            let _ = write_line(&out_c, &err).await;
                        }
                        return;
                    }
                }
            }

            match req.body(body_bytes).send().await {
                Ok(mut resp) => {
                    if let Some(sid) = resp
                        .headers()
                        .get("mcp-session-id")
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.to_string())
                    {
                        *sess_c.lock().await = Some(sid);
                    }
                    let status = resp.status().as_u16();
                    let mut buf = Vec::new();
                    while let Ok(Some(chunk)) = resp.chunk().await {
                        if buf.len().saturating_add(chunk.len()) > MAX_RESP_BYTES {
                            if let Some(id) = req_id {
                                let err = json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "error": {"code": -32603, "message": "AWS MCP response exceeded 10 MiB limit"}
                                });
                                let _ = write_line(&out_c, &err).await;
                            }
                            return;
                        }
                        buf.extend_from_slice(&chunk);
                    }
                    let text = String::from_utf8_lossy(&buf).into_owned();
                    if status >= 400 {
                        if let Some(id) = req_id {
                            let preview: String = text.chars().take(400).collect();
                            let err = json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": {"code": -32603, "message": format!("AWS MCP HTTP {status}: {preview}")}
                            });
                            let _ = write_line(&out_c, &err).await;
                        }
                        return;
                    }
                    for payload in parse_sse_or_json(&text) {
                        let _ = write_line(&out_c, &payload).await;
                    }
                }
                Err(e) => {
                    if let Some(id) = req_id {
                        let err = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {"code": -32603, "message": format!("AWS MCP request failed: {e}")}
                        });
                        let _ = write_line(&out_c, &err).await;
                    }
                }
            }
        });
    }
    Ok(())
}

async fn write_line(stdout: &Arc<Mutex<tokio::io::Stdout>>, val: &Value) -> Result<()> {
    let mut s = serde_json::to_string(val)?;
    s.push('\n');
    let mut guard = stdout.lock().await;
    guard.write_all(s.as_bytes()).await?;
    guard.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_validator_and_sigv4_work() {
        let u = validate_aws_endpoint("https://aws-mcp.us-east-1.api.aws/mcp?b=2&a=1", false).unwrap();
        assert_eq!(infer_region(&u, None), "us-east-1");
        assert_eq!(canonical_query_for(&u), "a=1&b=2");
        assert!(validate_aws_endpoint("http://aws-mcp.us-east-1.api.aws/mcp", false).is_err());
        assert!(validate_aws_endpoint("https://bucket.s3.amazonaws.com/mcp", false).is_err());
        assert!(validate_aws_endpoint("https://bucket.s3.amazonaws.com/mcp", true).is_ok());
        assert!(validate_aws_endpoint("https://evil.example/mcp", true).is_err());

        let hdrs = sign_sigv4(
            &u,
            "us-east-1",
            "aws-mcp",
            br#"{"jsonrpc":"2.0"}"#,
            &AwsCreds {
                access_key: "AKIAEXAMPLE".into(),
                secret_key: "secret".into(),
                session_token: Some("tok".into()),
                expires_at: None,
            },
        );
        assert!(hdrs.iter().any(|(k, v)| k == "Authorization" && v.starts_with("AWS4-HMAC-SHA256 ")));
        assert!(hdrs.iter().any(|(k, _)| k == "x-amz-security-token"));
    }
}

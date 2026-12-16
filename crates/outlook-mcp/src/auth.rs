use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use mcp_common::keychain;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::io::Read;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

const KEYCHAIN_SERVICE: &str = "streamline-outlook-mcp";
const KEYCHAIN_ACCOUNT: &str = "default";

// Minimal delegated scopes for Mail + Teams read/draft/send with silent refresh.
pub const SCOPES: &str = "Mail.ReadWrite Mail.Read Mail.Send Chat.Read Chat.ReadBasic User.Read offline_access openid profile";

#[derive(Debug, Clone)]
pub struct OAuthConfig {
    pub tenant_id: String,
    pub client_id: String,
}

fn validate_id(val: &str, label: &str) -> Result<String> {
    let t = val.trim();
    if t.is_empty()
        || t.len() > 128
        || !t.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
    {
        bail!("Invalid {label}: {val:?}");
    }
    Ok(t.to_string())
}

impl OAuthConfig {
    pub fn from_env() -> Result<Self> {
        let raw_tenant = std::env::var("MS365_MCP_TENANT_ID")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow!("Missing MS365_MCP_TENANT_ID environment variable (set your Entra tenant GUID or 'organizations')"))?;
        let raw_client = std::env::var("MS365_MCP_CLIENT_ID")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow!("Missing MS365_MCP_CLIENT_ID environment variable (set your Entra public client App ID)"))?;
        Ok(Self {
            tenant_id: validate_id(&raw_tenant, "MS365_MCP_TENANT_ID")?,
            client_id: validate_id(&raw_client, "MS365_MCP_CLIENT_ID")?,
        })
    }

    pub fn auth_url(&self) -> String {
        format!("https://login.microsoftonline.com/{}/oauth2/v2.0/authorize", self.tenant_id)
    }

    pub fn token_url(&self) -> String {
        format!("https://login.microsoftonline.com/{}/oauth2/v2.0/token", self.tenant_id)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct StoredToken {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_at: i64,
    pub scope: Option<String>,
    pub user_principal_name: Option<String>,
}

impl fmt::Debug for StoredToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredToken")
            .field("access_token", &"<redacted>")
            .field("refresh_token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .field("scope", &self.scope)
            .field("user_principal_name", &self.user_principal_name)
            .finish()
    }
}

#[derive(Debug, Deserialize)]
struct TokenEndpointResp {
    access_token: String,
    refresh_token: Option<String>,
    expires_in: Option<i64>,
    scope: Option<String>,
}

fn random_url_safe(num_bytes: usize) -> Result<String> {
    let mut buf = vec![0u8; num_bytes];
    let mut f = std::fs::File::open("/dev/urandom").context("open /dev/urandom")?;
    f.read_exact(&mut buf)?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&buf))
}

fn pkce_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
}

pub fn save_token_keychain(tok: &StoredToken) -> Result<()> {
    let json_str = serde_json::to_string(tok)?;
    keychain::save_generic_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT, &json_str)
}

pub fn load_token_keychain() -> Result<StoredToken> {
    let raw = keychain::load_generic_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT)
        .map_err(|_| anyhow!("Not signed in to Outlook MCP. Run `outlook-mcp login` once."))?;
    Ok(serde_json::from_str(&raw)?)
}

async fn read_http_request_head(stream: &mut tokio::net::TcpStream) -> Result<String> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 1024];
    let deadline = Instant::now() + Duration::from_secs(10);
    while buf.len() < 16384 {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        let n = match tokio::time::timeout(rem, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => break,
        };
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Interactive browser OAuth2 PKCE login against http://localhost:<port>.
pub async fn interactive_login(cfg: &OAuthConfig) -> Result<StoredToken> {
    // Bind IPv4 loopback; also attempt IPv6 loopback on the same port so browsers
    // preferring ::1 for `localhost` connect cleanly too.
    let v4 = TcpListener::bind("127.0.0.1:0").await?;
    let port = v4.local_addr()?.port();
    let v6 = TcpListener::bind(format!("[::1]:{port}")).await.ok();
    let redirect_uri = format!("http://localhost:{port}");

    let verifier = random_url_safe(48)?;
    let challenge = pkce_challenge(&verifier);
    let state = random_url_safe(24)?;

    let mut auth_u = url::Url::parse(&cfg.auth_url())?;
    auth_u
        .query_pairs_mut()
        .append_pair("client_id", &cfg.client_id)
        .append_pair("response_type", "code")
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("response_mode", "query")
        .append_pair("scope", SCOPES)
        .append_pair("state", &state)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("prompt", "select_account");

    eprintln!("Opening Microsoft sign-in in your browser...");
    eprintln!("If it does not open automatically, visit:\n{}\n", auth_u.as_str());
    let _ = std::process::Command::new("open").arg(auth_u.as_str()).spawn();

    let deadline = Instant::now() + Duration::from_secs(180);
    let (code, err_desc) = loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            bail!("Timed out waiting 180s for Microsoft OAuth callback");
        }
        let mut stream = if let Some(ref l6) = v6 {
            tokio::select! {
                r = tokio::time::timeout(rem, v4.accept()) => r.map_err(|_| anyhow!("OAuth timeout"))??.0,
                r = tokio::time::timeout(rem, l6.accept()) => r.map_err(|_| anyhow!("OAuth timeout"))??.0,
            }
        } else {
            tokio::time::timeout(rem, v4.accept())
                .await
                .map_err(|_| anyhow!("Timed out waiting 180s for Microsoft OAuth callback"))??
                .0
        };

        let req_str = read_http_request_head(&mut stream).await.unwrap_or_default();
        let first_line = req_str.lines().next().unwrap_or("");
        let path_and_q = first_line.split_whitespace().nth(1).unwrap_or("");
        // Ignore speculative empty preconnects or /favicon.ico requests
        if !path_and_q.starts_with('/') || path_and_q.starts_with("/favicon") {
            let _ = stream
                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            let _ = stream.shutdown().await;
            continue;
        }

        let Ok(parsed) = url::Url::parse(&format!("http://localhost{path_and_q}")) else {
            continue;
        };

        let mut code: Option<String> = None;
        let mut got_state: Option<String> = None;
        let mut err_desc: Option<String> = None;
        for (k, v) in parsed.query_pairs() {
            match k.as_ref() {
                "code" => code = Some(v.into_owned()),
                "state" => got_state = Some(v.into_owned()),
                "error" | "error_description" => {
                    err_desc = Some(match err_desc {
                        Some(prev) => format!("{prev}: {v}"),
                        None => v.into_owned(),
                    });
                }
                _ => {}
            }
        }

        let ok = err_desc.is_none() && code.is_some() && got_state.as_deref() == Some(state.as_str());
        let html = if ok {
            "<html><body style='font-family:system-ui;padding:40px'><h2>Signed in to Outlook MCP</h2><p>You can close this tab now.</p></body></html>"
        } else {
            "<html><body style='font-family:system-ui;padding:40px'><h2>Sign-in failed</h2><p>Check your terminal for details.</p></body></html>"
        };
        let http_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            html.len(),
            html
        );
        let _ = stream.write_all(http_resp.as_bytes()).await;
        let _ = stream.shutdown().await;

        if got_state.as_deref() != Some(state.as_str()) && err_desc.is_none() {
            bail!("OAuth state mismatch");
        }
        break (code, err_desc);
    };

    if let Some(e) = err_desc {
        bail!("Microsoft sign-in returned error: {e}");
    }
    let code = code.ok_or_else(|| anyhow!("Missing authorization code in callback"))?;

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()?;
    let resp = http
        .post(&cfg.token_url())
        .form(&[
            ("client_id", cfg.client_id.as_str()),
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", redirect_uri.as_str()),
            ("code_verifier", verifier.as_str()),
            ("scope", SCOPES),
        ])
        .send()
        .await?;
    let status = resp.status();
    let text = resp.text().await?;
    if !status.is_success() {
        bail!("Token exchange failed ({status}): {text}");
    }
    let tr: TokenEndpointResp = serde_json::from_str(&text)?;
    let refresh_token = tr
        .refresh_token
        .ok_or_else(|| anyhow!("No refresh_token returned (offline_access required)"))?;
    let now = chrono::Utc::now().timestamp();
    let expires_at = now.saturating_add(tr.expires_in.unwrap_or(3600).max(0));

    let me_resp = http
        .get("https://graph.microsoft.com/v1.0/me?$select=displayName,mail,userPrincipalName")
        .bearer_auth(&tr.access_token)
        .send()
        .await?;
    let me_json: serde_json::Value = me_resp.json().await.unwrap_or_default();
    let upn = me_json
        .get("mail")
        .or_else(|| me_json.get("userPrincipalName"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let stored = StoredToken {
        access_token: tr.access_token,
        refresh_token,
        expires_at,
        scope: tr.scope,
        user_principal_name: upn,
    };
    let to_save = stored.clone();
    tokio::task::spawn_blocking(move || save_token_keychain(&to_save)).await??;
    Ok(stored)
}

#[derive(Clone)]
pub struct TokenManager {
    cfg: OAuthConfig,
    http: reqwest::Client,
    cached: Arc<Mutex<Option<StoredToken>>>,
}

impl TokenManager {
    pub fn new(cfg: OAuthConfig, http: reqwest::Client) -> Self {
        let initial = load_token_keychain().ok();
        Self {
            cfg,
            http,
            cached: Arc::new(Mutex::new(initial)),
        }
    }

    pub async fn access_token(&self) -> Result<String> {
        self.get_token(false).await
    }

    pub async fn force_refresh(&self) -> Result<String> {
        self.get_token(true).await
    }

    async fn get_token(&self, force: bool) -> Result<String> {
        let mut guard = self.cached.lock().await;
        let now = chrono::Utc::now().timestamp();

        if !force {
            if let Some(ref tok) = *guard {
                if tok.expires_at > now + 120 {
                    return Ok(tok.access_token.clone());
                }
            }
        }

        // Re-read Keychain via spawn_blocking so we adopt any fresher token rotated by
        // another concurrent local MCP client process.
        let kc_tok = tokio::task::spawn_blocking(load_token_keychain)
            .await
            .ok()
            .and_then(|r| r.ok());

        if let Some(kc) = kc_tok {
            let adopt = match *guard {
                None => true,
                Some(ref cur) => kc.expires_at > cur.expires_at,
            };
            if adopt {
                *guard = Some(kc);
            }
        }

        if !force {
            if let Some(ref tok) = *guard {
                if tok.expires_at > now + 120 {
                    return Ok(tok.access_token.clone());
                }
            }
        }

        let current = guard
            .as_ref()
            .ok_or_else(|| anyhow!("Not signed in to Outlook MCP. Run `outlook-mcp login` once."))?;

        let refresh = current.refresh_token.clone();
        let upn = current.user_principal_name.clone();
        let resp = self
            .http
            .post(&self.cfg.token_url())
            .form(&[
                ("client_id", self.cfg.client_id.as_str()),
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh.as_str()),
                ("scope", SCOPES),
            ])
            .send()
            .await
            .context("Microsoft token refresh request failed")?;

        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            bail!("Microsoft token refresh failed ({status}): {text}. Re-run `outlook-mcp login`.");
        }
        let tr: TokenEndpointResp = serde_json::from_str(&text)?;
        let updated = StoredToken {
            access_token: tr.access_token.clone(),
            refresh_token: tr.refresh_token.unwrap_or(refresh),
            expires_at: chrono::Utc::now()
                .timestamp()
                .saturating_add(tr.expires_in.unwrap_or(3600).max(0)),
            scope: tr.scope,
            user_principal_name: upn,
        };
        let to_save = updated.clone();
        if let Err(e) = tokio::task::spawn_blocking(move || save_token_keychain(&to_save)).await? {
            eprintln!("outlook-mcp: warning: failed to persist refreshed token to Keychain: {e:#}");
        }
        *guard = Some(updated);
        Ok(tr.access_token)
    }
}

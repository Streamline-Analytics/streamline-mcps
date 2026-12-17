//! Entra ID authentication for Microsoft Fabric, Power BI, OneLake Storage, and Azure ARM.
//!
//! Supports all `microsoft/fabric-cli` `v1.9.0` auth modes:
//! - Interactive browser SSO (OAuth2 PKCE S256 via `platform::open_https_url` + refresh token)
//! - Azure CLI (`--azure-cli` via `az.cmd` / `az` with `CREATE_NO_WINDOW`)
//! - Service Principal (`-u <client_id> -p <secret> -t <tenant>` or `--federated-token <jwt>`)
//! - Managed Identity (`-I` / `--identity` via Azure IMDS)
//! - Direct environment tokens (`FAB_TOKEN`, `FAB_TOKEN_ONELAKE`, `FAB_TOKEN_AZURE`)
//!
//! Credentials are stored in the OS Keychain (macOS Keychain / Windows Credential Manager /
//! Linux Secret Service) with optional `0600` file fallback when `encryption_fallback_enabled=true`.

use crate::config::{write_private_file, FabConfig};
use crate::error::{ErrorCode, FabError, FabResult};
use crate::platform;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Duration, Utc};
use rand::RngCore;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::RwLock;

/// Official Microsoft Fabric CLI public client ID.
pub const FAB_DEFAULT_CLIENT_ID: &str = "5814bfb4-2705-4994-b8d6-39aabeb5eaeb";
const KEYRING_SERVICE: &str = "streamline-fab";
const KEYRING_ACCOUNT: &str = "auth-session";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Audience {
    Fabric,
    PowerBi,
    Storage,
    Azure,
}

impl Audience {
    pub fn from_str_ci(s: &str) -> FabResult<Self> {
        match s.to_ascii_lowercase().as_str() {
            "fabric" => Ok(Self::Fabric),
            "powerbi" | "pbi" => Ok(Self::PowerBi),
            "storage" | "onelake" => Ok(Self::Storage),
            "azure" | "arm" => Ok(Self::Azure),
            _ => Err(FabError::new(
                ErrorCode::InvalidInput,
                format!("Invalid audience '{}'. Allowed: fabric, powerbi, storage, azure", s),
            )),
        }
    }

    pub fn scope(&self) -> &'static str {
        match self {
            Self::Fabric => "https://api.fabric.microsoft.com/.default",
            Self::PowerBi => "https://analysis.windows.net/powerbi/api/.default",
            Self::Storage => "https://storage.azure.com/.default",
            Self::Azure => "https://management.azure.com/.default",
        }
    }

    pub fn az_resource(&self) -> &'static str {
        match self {
            Self::Fabric => "https://api.fabric.microsoft.com",
            Self::PowerBi => "https://analysis.windows.net/powerbi/api",
            Self::Storage => "https://storage.azure.com",
            Self::Azure => "https://management.azure.com",
        }
    }

    pub fn env_token_name(&self) -> &'static str {
        match self {
            Self::Fabric | Self::PowerBi => "FAB_TOKEN",
            Self::Storage => "FAB_TOKEN_ONELAKE",
            Self::Azure => "FAB_TOKEN_AZURE",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityMode {
    User,
    ServicePrincipal,
    ServicePrincipalFederated,
    ManagedIdentity,
    AzureCli,
    EnvToken,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct CachedToken {
    pub access_token: String,
    pub expires_at: DateTime<Utc>,
}

impl std::fmt::Debug for CachedToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedToken")
            .field("access_token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct AuthSession {
    pub mode: IdentityMode,
    pub tenant_id: String,
    pub account: Option<String>,
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub federated_token: Option<String>,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub tokens: HashMap<Audience, CachedToken>,
    #[serde(skip)]
    pub storage_backend: String,
}

impl std::fmt::Debug for AuthSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthSession")
            .field("mode", &self.mode)
            .field("tenant_id", &self.tenant_id)
            .field("account", &self.account)
            .field("client_id", &self.client_id)
            .field("client_secret", &self.client_secret.as_ref().map(|_| "[REDACTED]"))
            .field("federated_token", &self.federated_token.as_ref().map(|_| "[REDACTED]"))
            .field("refresh_token", &self.refresh_token.as_ref().map(|_| "[REDACTED]"))
            .field("storage_backend", &self.storage_backend)
            .finish()
    }
}

#[derive(Clone, Default)]
pub struct LoginOptions {
    pub username: Option<String>,
    pub password: Option<String>,
    pub tenant: Option<String>,
    pub identity: bool,
    pub certificate: Option<String>,
    pub federated_token: Option<String>,
    pub azure_cli: bool,
}

impl std::fmt::Debug for LoginOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginOptions")
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("tenant", &self.tenant)
            .field("identity", &self.identity)
            .field("federated_token", &self.federated_token.as_ref().map(|_| "[REDACTED]"))
            .field("azure_cli", &self.azure_cli)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthStatus {
    pub logged_in: bool,
    pub mode: Option<IdentityMode>,
    pub account: Option<String>,
    pub tenant_id: Option<String>,
    pub auth_source: String,
}

pub struct AuthManager {
    http: Client,
    config_dir: PathBuf,
    encryption_fallback: bool,
    session: Arc<RwLock<Option<AuthSession>>>,
    static_override: Option<String>,
}

impl AuthManager {
    pub fn new(cfg: &FabConfig) -> FabResult<Self> {
        let http = Client::builder()
            .user_agent(format!("streamline-fab/{}", env!("CARGO_PKG_VERSION")))
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .map_err(|e| FabError::new(ErrorCode::UnexpectedError, format!("HTTP client error: {}", e)))?;
        let loaded = load_session(&cfg.config_dir, cfg.get_bool("encryption_fallback_enabled"));
        Ok(Self {
            http,
            config_dir: cfg.config_dir.clone(),
            encryption_fallback: cfg.get_bool("encryption_fallback_enabled"),
            session: Arc::new(RwLock::new(loaded)),
            static_override: None,
        })
    }

    /// Create an auth manager backed by a fixed bearer token (used in unit/wiremock tests).
    pub fn with_static_token(token: impl Into<String>) -> Self {
        Self {
            http: Client::new(),
            config_dir: PathBuf::new(),
            encryption_fallback: false,
            session: Arc::new(RwLock::new(None)),
            static_override: Some(token.into()),
        }
    }

    pub async fn login(&self, opts: LoginOptions) -> FabResult<AuthStatus> {
        let tenant = opts
            .tenant
            .clone()
            .or_else(|| std::env::var("FAB_TENANT_ID").ok())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "organizations".to_string());
        validate_tenant(&tenant)?;

        let session = if opts.azure_cli {
            let tok = fetch_az_cli_token(Audience::Fabric)?;
            let claims = decode_jwt_claims(&tok.access_token);
            let mut tokens = HashMap::new();
            tokens.insert(Audience::Fabric, tok);
            AuthSession {
                mode: IdentityMode::AzureCli,
                tenant_id: claims.tid.unwrap_or(tenant),
                account: claims.account,
                client_id: None,
                client_secret: None,
                federated_token: None,
                refresh_token: None,
                tokens,
                storage_backend: String::new(),
            }
        } else if opts.identity {
            let tok = self
                .fetch_imds_token(Audience::Fabric, opts.username.as_deref())
                .await?;
            let claims = decode_jwt_claims(&tok.access_token);
            let mut tokens = HashMap::new();
            tokens.insert(Audience::Fabric, tok);
            AuthSession {
                mode: IdentityMode::ManagedIdentity,
                tenant_id: claims.tid.filter(|t| validate_tenant(t).is_ok()).unwrap_or(tenant),
                account: claims.account.or(opts.username.clone()),
                client_id: opts.username,
                client_secret: None,
                federated_token: None,
                refresh_token: None,
                tokens,
                storage_backend: String::new(),
            }
        } else if let Some(ref fed) = opts.federated_token {
            let client_id = opts.username.clone().ok_or_else(|| {
                FabError::new(
                    ErrorCode::ServicePrincipalAuthMissing,
                    "Service principal federated login requires -u/--username <client_id> and -t/--tenant <tenant_id>.",
                )
            })?;
            let tok = self
                .fetch_spn_federated_token(&tenant, &client_id, fed, Audience::Fabric)
                .await?;
            let claims = decode_jwt_claims(&tok.access_token);
            let mut tokens = HashMap::new();
            tokens.insert(Audience::Fabric, tok);
            AuthSession {
                mode: IdentityMode::ServicePrincipalFederated,
                tenant_id: claims.tid.filter(|t| validate_tenant(t).is_ok()).unwrap_or(tenant),
                account: Some(client_id.clone()),
                client_id: Some(client_id),
                client_secret: None,
                federated_token: Some(fed.clone()),
                refresh_token: None,
                tokens,
                storage_backend: String::new(),
            }
        } else if opts.certificate.is_some() {
            return Err(FabError::new(
                ErrorCode::InvalidCertificate,
                "Certificate SPN login: use `--federated-token`, `-u/-p` client secret, `--azure-cli`, or interactive browser login.",
            ));
        } else if let (Some(client_id), Some(secret)) = (opts.username.clone(), opts.password.clone()) {
            let tok = self
                .fetch_spn_secret_token(&tenant, &client_id, &secret, Audience::Fabric)
                .await?;
            let claims = decode_jwt_claims(&tok.access_token);
            let mut tokens = HashMap::new();
            tokens.insert(Audience::Fabric, tok);
            AuthSession {
                mode: IdentityMode::ServicePrincipal,
                tenant_id: claims.tid.filter(|t| validate_tenant(t).is_ok()).unwrap_or(tenant),
                account: Some(client_id.clone()),
                client_id: Some(client_id),
                client_secret: Some(secret),
                federated_token: None,
                refresh_token: None,
                tokens,
                storage_backend: String::new(),
            }
        } else {
            // Interactive Entra ID PKCE browser sign-in
            self.interactive_pkce_login(&tenant).await?
        };

        let mut session = session;
        let backend = save_session(&self.config_dir, self.encryption_fallback, &session)?;
        session.storage_backend = backend.clone();
        let status = AuthStatus {
            logged_in: true,
            mode: Some(session.mode.clone()),
            account: session.account.clone(),
            tenant_id: Some(session.tenant_id.clone()),
            auth_source: backend,
        };
        *self.session.write().await = Some(session);
        Ok(status)
    }

    pub async fn logout(&self) -> FabResult<()> {
        *self.session.write().await = None;
        delete_session(&self.config_dir);
        Ok(())
    }

    pub async fn status(&self) -> AuthStatus {
        if let Ok(tok) = std::env::var("FAB_TOKEN") {
            if !tok.trim().is_empty() {
                let claims = decode_jwt_claims(tok.trim());
                return AuthStatus {
                    logged_in: true,
                    mode: Some(IdentityMode::EnvToken),
                    account: claims.account,
                    tenant_id: claims.tid,
                    auth_source: "FAB_TOKEN environment variable".to_string(),
                };
            }
        }
        let guard = self.session.read().await;
        if let Some(ref s) = *guard {
            AuthStatus {
                logged_in: true,
                mode: Some(s.mode.clone()),
                account: s.account.clone(),
                tenant_id: Some(s.tenant_id.clone()),
                auth_source: if s.storage_backend.is_empty() {
                    "keychain".to_string()
                } else {
                    s.storage_backend.clone()
                },
            }
        } else {
            AuthStatus {
                logged_in: false,
                mode: None,
                account: None,
                tenant_id: None,
                auth_source: "none".to_string(),
            }
        }
    }

    /// Retrieve a valid bearer token for `audience`, refreshing transparently as needed.
    pub async fn get_token(&self, audience: Audience) -> FabResult<String> {
        if let Some(ref fixed) = self.static_override {
            return Ok(fixed.clone());
        }

        // 1. Direct env var token override (matches ms-fabric-cli CI/CD env vars)
        if let Ok(env_tok) = std::env::var(audience.env_token_name()) {
            if !env_tok.trim().is_empty() {
                return Ok(env_tok.trim().to_string());
            }
        }

        // 2. Check cached token in active session (with 2-minute expiry margin)
        {
            let guard = self.session.read().await;
            if let Some(ref sess) = *guard {
                if let Some(cached) = sess.tokens.get(&audience) {
                    if cached.expires_at > Utc::now() + Duration::seconds(120) {
                        return Ok(cached.access_token.clone());
                    }
                }
            }
        }

        // 3. Refresh using stored session mode
        let current = self.session.read().await.clone();
        if let Some(mut sess) = current {
            let refreshed = match sess.mode {
                IdentityMode::AzureCli => fetch_az_cli_token(audience)?,
                IdentityMode::ManagedIdentity => {
                    self.fetch_imds_token(audience, sess.client_id.as_deref())
                        .await?
                }
                IdentityMode::ServicePrincipal => {
                    let cid = sess.client_id.as_deref().ok_or_else(|| {
                        FabError::new(ErrorCode::AuthenticationFailed, "Missing client_id in session")
                    })?;
                    let sec = sess.client_secret.as_deref().ok_or_else(|| {
                        FabError::new(ErrorCode::AuthenticationFailed, "Missing client_secret in session")
                    })?;
                    self.fetch_spn_secret_token(&sess.tenant_id, cid, sec, audience)
                        .await?
                }
                IdentityMode::ServicePrincipalFederated => {
                    let cid = sess.client_id.as_deref().ok_or_else(|| {
                        FabError::new(ErrorCode::AuthenticationFailed, "Missing client_id in session")
                    })?;
                    let fed = sess.federated_token.as_deref().ok_or_else(|| {
                        FabError::new(ErrorCode::AuthenticationFailed, "Missing federated_token in session")
                    })?;
                    self.fetch_spn_federated_token(&sess.tenant_id, cid, fed, audience)
                        .await?
                }
                IdentityMode::User => {
                    let rt = sess.refresh_token.clone().ok_or_else(|| {
                        FabError::new(
                            ErrorCode::AuthenticationFailed,
                            "Session expired and no refresh token is available. Run `streamline-fab auth login`.",
                        )
                    })?;
                    let (tok, new_rt) = self
                        .exchange_refresh_token(&sess.tenant_id, &rt, audience)
                        .await?;
                    if let Some(next_rt) = new_rt {
                        sess.refresh_token = Some(next_rt);
                    }
                    tok
                }
                IdentityMode::EnvToken => {
                    return Err(FabError::new(
                        ErrorCode::AuthenticationFailed,
                        "Environment token missing or expired.",
                    ));
                }
            };
            let out = refreshed.access_token.clone();
            sess.tokens.insert(audience, refreshed);
            let _ = save_session(&self.config_dir, self.encryption_fallback, &sess);
            *self.session.write().await = Some(sess);
            return Ok(out);
        }

        // 4. Fallback: if user is logged into Azure CLI, try `az account get-access-token` seamlessly
        if let Ok(tok) = fetch_az_cli_token(audience) {
            return Ok(tok.access_token);
        }

        Err(FabError::new(
            ErrorCode::AuthenticationFailed,
            "Not authenticated. Run `streamline-fab auth login` (or `streamline-fab auth login --azure-cli`).",
        ))
    }

    async fn interactive_pkce_login(&self, tenant: &str) -> FabResult<AuthSession> {
        let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|e| {
            FabError::new(ErrorCode::AuthenticationFailed, format!("Failed binding loopback callback: {}", e))
        })?;
        let port = listener
            .local_addr()
            .map_err(|e| FabError::new(ErrorCode::AuthenticationFailed, e.to_string()))?
            .port();
        let redirect_uri = format!("http://localhost:{}", port);

        let (verifier, challenge) = generate_pkce_pair();
        let state = random_b64url(24);
        let scope = format!("{} offline_access openid profile", Audience::Fabric.scope());

        let mut auth_url = url::Url::parse(&format!(
            "https://login.microsoftonline.com/{}/oauth2/v2.0/authorize",
            tenant
        ))
        .map_err(|e| FabError::new(ErrorCode::AuthenticationFailed, e.to_string()))?;
        auth_url
            .query_pairs_mut()
            .append_pair("client_id", FAB_DEFAULT_CLIENT_ID)
            .append_pair("response_type", "code")
            .append_pair("redirect_uri", &redirect_uri)
            .append_pair("response_mode", "query")
            .append_pair("scope", &scope)
            .append_pair("state", &state)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");

        eprintln!("Opening browser for Microsoft Fabric sign-in...");
        platform::open_https_url(auth_url.as_str(), Some("login.microsoftonline.com"))?;

        let (code, returned_state) = tokio::time::timeout(
            std::time::Duration::from_secs(180),
            receive_oauth_callback(listener),
        )
        .await
        .map_err(|_| {
            FabError::new(
                ErrorCode::AuthenticationFailed,
                "Timed out waiting for browser sign-in (180s).",
            )
        })??;

        if returned_state != state {
            return Err(FabError::new(
                ErrorCode::AuthenticationFailed,
                "OAuth2 state mismatch — possible CSRF attempt.",
            ));
        }

        let token_url = format!(
            "https://login.microsoftonline.com/{}/oauth2/v2.0/token",
            tenant
        );
        let resp = self
            .http
            .post(&token_url)
            .form(&[
                ("client_id", FAB_DEFAULT_CLIENT_ID),
                ("grant_type", "authorization_code"),
                ("code", code.as_str()),
                ("redirect_uri", redirect_uri.as_str()),
                ("code_verifier", verifier.as_str()),
                ("scope", scope.as_str()),
            ])
            .send()
            .await
            .map_err(|e| FabError::new(ErrorCode::AuthenticationFailed, format!("Token exchange failed: {}", e)))?;

        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        if status >= 400 {
            return Err(FabError::with_status(
                ErrorCode::AuthenticationFailed,
                status,
                format!("Entra ID token exchange failed: {}", extract_oauth_error(&body)),
            ));
        }

        let parsed: OAuthTokenResponse = serde_json::from_str(&body)
            .map_err(|e| FabError::new(ErrorCode::AuthenticationFailed, format!("Invalid token JSON: {}", e)))?;
        let claims = decode_jwt_claims(&parsed.access_token);
        let cached = CachedToken {
            access_token: parsed.access_token,
            expires_at: Utc::now() + Duration::seconds(parsed.expires_in.unwrap_or(3600) as i64),
        };
        let mut tokens = HashMap::new();
        tokens.insert(Audience::Fabric, cached);

        Ok(AuthSession {
            mode: IdentityMode::User,
            tenant_id: claims
                .tid
                .filter(|t| validate_tenant(t).is_ok())
                .unwrap_or_else(|| tenant.to_string()),
            account: claims.account,
            client_id: Some(FAB_DEFAULT_CLIENT_ID.to_string()),
            client_secret: None,
            federated_token: None,
            refresh_token: parsed.refresh_token,
            tokens,
            storage_backend: String::new(),
        })
    }

    async fn exchange_refresh_token(
        &self,
        tenant: &str,
        refresh_token: &str,
        audience: Audience,
    ) -> FabResult<(CachedToken, Option<String>)> {
        let token_url = format!(
            "https://login.microsoftonline.com/{}/oauth2/v2.0/token",
            tenant
        );
        let scope = format!("{} offline_access", audience.scope());
        let resp = self
            .http
            .post(&token_url)
            .form(&[
                ("client_id", FAB_DEFAULT_CLIENT_ID),
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_token),
                ("scope", scope.as_str()),
            ])
            .send()
            .await
            .map_err(|e| FabError::new(ErrorCode::AuthenticationFailed, format!("Token refresh failed: {}", e)))?;
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        if status >= 400 {
            return Err(FabError::with_status(
                ErrorCode::AuthenticationFailed,
                status,
                format!("Token refresh failed: {}", extract_oauth_error(&body)),
            ));
        }
        let parsed: OAuthTokenResponse = serde_json::from_str(&body)
            .map_err(|e| FabError::new(ErrorCode::AuthenticationFailed, format!("Invalid token JSON: {}", e)))?;
        let cached = CachedToken {
            access_token: parsed.access_token,
            expires_at: Utc::now() + Duration::seconds(parsed.expires_in.unwrap_or(3600) as i64),
        };
        Ok((cached, parsed.refresh_token))
    }

    async fn fetch_spn_secret_token(
        &self,
        tenant: &str,
        client_id: &str,
        client_secret: &str,
        audience: Audience,
    ) -> FabResult<CachedToken> {
        let token_url = format!(
            "https://login.microsoftonline.com/{}/oauth2/v2.0/token",
            tenant
        );
        let resp = self
            .http
            .post(&token_url)
            .form(&[
                ("client_id", client_id),
                ("client_secret", client_secret),
                ("grant_type", "client_credentials"),
                ("scope", audience.scope()),
            ])
            .send()
            .await
            .map_err(|e| FabError::new(ErrorCode::AuthenticationFailed, format!("SPN auth failed: {}", e)))?;
        parse_token_response(resp).await
    }

    async fn fetch_spn_federated_token(
        &self,
        tenant: &str,
        client_id: &str,
        assertion: &str,
        audience: Audience,
    ) -> FabResult<CachedToken> {
        let token_url = format!(
            "https://login.microsoftonline.com/{}/oauth2/v2.0/token",
            tenant
        );
        let resp = self
            .http
            .post(&token_url)
            .form(&[
                ("client_id", client_id),
                ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
                ("client_assertion", assertion),
                ("grant_type", "client_credentials"),
                ("scope", audience.scope()),
            ])
            .send()
            .await
            .map_err(|e| FabError::new(ErrorCode::AuthenticationFailed, format!("Federated SPN auth failed: {}", e)))?;
        parse_token_response(resp).await
    }

    async fn fetch_imds_token(
        &self,
        audience: Audience,
        client_id: Option<&str>,
    ) -> FabResult<CachedToken> {
        let mut url = url::Url::parse("http://169.254.169.254/metadata/identity/oauth2/token")
            .unwrap();
        url.query_pairs_mut()
            .append_pair("api-version", "2018-02-01")
            .append_pair("resource", audience.az_resource());
        if let Some(cid) = client_id {
            url.query_pairs_mut().append_pair("client_id", cid);
        }
        let resp = self
            .http
            .get(url)
            .header("Metadata", "true")
            .send()
            .await
            .map_err(|e| {
                FabError::new(
                    ErrorCode::AuthenticationFailed,
                    format!("Managed Identity IMDS request failed: {}", e),
                )
            })?;
        parse_token_response(resp).await
    }
}

#[derive(Deserialize)]
struct OAuthTokenResponse {
    access_token: String,
    expires_in: Option<u64>,
    refresh_token: Option<String>,
}

async fn parse_token_response(resp: reqwest::Response) -> FabResult<CachedToken> {
    let status = resp.status().as_u16();
    let body = resp.text().await.unwrap_or_default();
    if status >= 400 {
        return Err(FabError::with_status(
            ErrorCode::AuthenticationFailed,
            status,
            format!("Entra ID authentication failed: {}", extract_oauth_error(&body)),
        ));
    }
    let parsed: OAuthTokenResponse = serde_json::from_str(&body)
        .map_err(|e| FabError::new(ErrorCode::AuthenticationFailed, format!("Invalid token JSON: {}", e)))?;
    Ok(CachedToken {
        access_token: parsed.access_token,
        expires_at: Utc::now() + Duration::seconds(parsed.expires_in.unwrap_or(3600) as i64),
    })
}

fn fetch_az_cli_token(audience: Audience) -> FabResult<CachedToken> {
    let candidates = platform::az_cli_candidates();
    let mut last_err = String::new();
    for bin in &candidates {
        match platform::run_cli_output(
            bin,
            &[
                "account",
                "get-access-token",
                "--resource",
                audience.az_resource(),
                "--query",
                "accessToken",
                "-o",
                "tsv",
            ],
        ) {
            Ok(out) if out.status.success() => {
                let tok = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !tok.is_empty() {
                    let claims = decode_jwt_claims(&tok);
                    let exp = claims
                        .exp
                        .and_then(|e| DateTime::from_timestamp(e, 0))
                        .unwrap_or_else(|| Utc::now() + Duration::minutes(45));
                    return Ok(CachedToken {
                        access_token: tok,
                        expires_at: exp,
                    });
                }
            }
            Ok(out) => {
                last_err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                break; // Real `az` ran and failed (e.g. not logged in); do not fall through to other binaries
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                last_err = e.to_string();
            }
            Err(e) => {
                last_err = e.to_string();
                break;
            }
        }
    }
    Err(FabError::new(
        ErrorCode::AuthenticationFailed,
        format!("Azure CLI token acquisition failed (run `az login`): {}", last_err),
    ))
}

async fn receive_oauth_callback(listener: TcpListener) -> FabResult<(String, String)> {
    // Loop until we receive the actual OAuth callback (ignoring browser preconnects / favicon.ico).
    for _ in 0..16 {
        let (mut socket, _) = listener.accept().await.map_err(|e| {
            FabError::new(
                ErrorCode::AuthenticationFailed,
                format!("Callback accept failed: {}", e),
            )
        })?;
        let mut buf = vec![0u8; 8192];
        let n = socket.read(&mut buf).await.unwrap_or(0);
        if n == 0 {
            continue;
        }
        let req_str = String::from_utf8_lossy(&buf[..n]);
        let first_line = req_str.lines().next().unwrap_or("");
        let path = first_line.split_whitespace().nth(1).unwrap_or("/");
        if path.starts_with("/favicon.ico") {
            let _ = socket
                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            continue;
        }
        let Ok(fake_url) = url::Url::parse(&format!("http://localhost{}", path)) else {
            continue;
        };

        let mut code = None;
        let mut state = None;
        let mut err = None;
        for (k, v) in fake_url.query_pairs() {
            match k.as_ref() {
                "code" => code = Some(v.into_owned()),
                "state" => state = Some(v.into_owned()),
                "error_description" | "error" => err = Some(v.into_owned()),
                _ => {}
            }
        }
        if code.is_none() && err.is_none() {
            let _ = socket
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await;
            continue;
        }

        let html = if err.is_none() && code.is_some() {
            "<html><body style='font-family:sans-serif;padding:2rem'><h2>Signed in to Streamline Fab</h2><p>You can close this window and return to your terminal.</p></body></html>"
        } else {
            "<html><body style='font-family:sans-serif;padding:2rem'><h2>Sign-in failed</h2><p>Return to your terminal for details.</p></body></html>"
        };
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            html.len(),
            html
        );
        let _ = socket.write_all(response.as_bytes()).await;

        if let Some(e) = err {
            return Err(FabError::new(ErrorCode::AuthenticationFailed, e));
        }
        return match (code, state) {
            (Some(c), Some(s)) => Ok((c, s)),
            _ => Err(FabError::new(
                ErrorCode::AuthenticationFailed,
                "Missing authorization code or state in OAuth callback.",
            )),
        };
    }
    Err(FabError::new(
        ErrorCode::AuthenticationFailed,
        "Did not receive a valid OAuth callback request.",
    ))
}

pub fn generate_pkce_pair() -> (String, String) {
    let verifier = random_b64url(48);
    let digest = Sha256::digest(verifier.as_bytes());
    let challenge = URL_SAFE_NO_PAD.encode(digest);
    (verifier, challenge)
}

fn random_b64url(num_bytes: usize) -> String {
    let mut bytes = vec![0u8; num_bytes];
    rand::thread_rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn validate_tenant(tenant: &str) -> FabResult<()> {
    if tenant.is_empty()
        || tenant == "."
        || tenant == ".."
        || tenant.contains("..")
        || tenant.starts_with('.')
        || tenant.ends_with('.')
        || !tenant
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
    {
        return Err(FabError::new(
            ErrorCode::InvalidInput,
            format!("Invalid tenant identifier '{}'", tenant),
        ));
    }
    Ok(())
}

struct JwtClaims {
    account: Option<String>,
    tid: Option<String>,
    exp: Option<i64>,
}

fn decode_jwt_claims(jwt: &str) -> JwtClaims {
    let mut out = JwtClaims {
        account: None,
        tid: None,
        exp: None,
    };
    let Some(payload) = jwt.split('.').nth(1) else {
        return out;
    };
    let Ok(bytes) = URL_SAFE_NO_PAD.decode(payload) else {
        return out;
    };
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return out;
    };
    out.account = v
        .get("upn")
        .or_else(|| v.get("preferred_username"))
        .or_else(|| v.get("appid"))
        .or_else(|| v.get("oid"))
        .and_then(|s| s.as_str())
        .map(|s| s.to_string());
    out.tid = v.get("tid").and_then(|s| s.as_str()).map(|s| s.to_string());
    out.exp = v.get("exp").and_then(|n| n.as_i64());
    out
}

fn extract_oauth_error(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| {
            v.get("error_description")
                .or_else(|| v.get("error"))
                .and_then(|s| s.as_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| body.chars().take(300).collect())
}

fn fallback_session_path(config_dir: &std::path::Path) -> PathBuf {
    config_dir.join("session.json")
}

fn load_session(config_dir: &std::path::Path, fallback_enabled: bool) -> Option<AuthSession> {
    if let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT) {
        if let Ok(raw) = entry.get_password() {
            if let Ok(mut sess) = serde_json::from_str::<AuthSession>(&raw) {
                sess.storage_backend = "keychain".to_string();
                return Some(sess);
            }
        }
    }
    if fallback_enabled {
        let p = fallback_session_path(config_dir);
        if let Ok(raw) = std::fs::read_to_string(p) {
            if let Ok(mut sess) = serde_json::from_str::<AuthSession>(&raw) {
                sess.storage_backend = "plaintext-fallback-file (0600)".to_string();
                return Some(sess);
            }
        }
    }
    None
}

fn save_session(
    config_dir: &std::path::Path,
    fallback_enabled: bool,
    sess: &AuthSession,
) -> FabResult<String> {
    let raw = serde_json::to_string(sess)
        .map_err(|e| FabError::new(ErrorCode::InvalidJson, e.to_string()))?;
    if let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT) {
        if entry.set_password(&raw).is_ok() {
            return Ok("keychain".to_string());
        }
    }
    if fallback_enabled {
        write_private_file(&fallback_session_path(config_dir), raw.as_bytes())?;
        return Ok("plaintext-fallback-file (0600)".to_string());
    }
    Err(FabError::new(
        ErrorCode::EncryptionFailed,
        "OS keychain unavailable. Enable fallback storage with `streamline-fab config set encryption_fallback_enabled true`.",
    ))
}

fn delete_session(config_dir: &std::path::Path) {
    if let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT) {
        let _ = entry.delete_credential();
    }
    let _ = std::fs::remove_file(fallback_session_path(config_dir));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_pair_generates_valid_s256() {
        let (v, c) = generate_pkce_pair();
        assert!(v.len() >= 43);
        assert_eq!(c, URL_SAFE_NO_PAD.encode(Sha256::digest(v.as_bytes())));
    }

    #[test]
    fn tenant_validator_blocks_injection() {
        assert!(validate_tenant("common").is_ok());
        assert!(validate_tenant("12345678-1234-1234-1234-1234567890ab").is_ok());
        assert!(validate_tenant("evil.com/../../x").is_err());
        assert!(validate_tenant("").is_err());
    }
}

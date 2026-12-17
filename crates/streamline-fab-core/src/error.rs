//! Structured errors and exit codes matching `microsoft/fabric-cli` (`v1.9.0`).

use thiserror::Error;

pub const EXIT_CODE_SUCCESS: i32 = 0;
pub const EXIT_CODE_ERROR: i32 = 1;
pub const EXIT_CODE_CANCELLED_OR_MISUSE: i32 = 2;
pub const EXIT_CODE_AUTHORIZATION_REQUIRED: i32 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    AlreadyExists,
    AlreadyRunning,
    AuthenticationFailed,
    BadRequest,
    Conflict,
    ContextLoadFailed,
    DuplicateGatewayName,
    EncryptionFailed,
    Forbidden,
    InvalidAccessMode,
    InvalidCertificate,
    InvalidCertificatePath,
    InvalidDefinitionPayload,
    InvalidHostname,
    InvalidElementType,
    InvalidEntriesFormat,
    InvalidFormat,
    InvalidGuid,
    InvalidInput,
    InvalidItemType,
    InvalidJson,
    InvalidOperation,
    InvalidPath,
    InvalidProperty,
    InvalidDeltaTable,
    InvalidQueryFields,
    InvalidWorkspaceType,
    InvalidQuery,
    InternalServerError,
    UnsupportedItemType,
    UnsupportedCommand,
    UnexpectedError,
    ItemDisplayNameAlreadyInUse,
    MaxRetriesExceeded,
    NotFound,
    NotRunnable,
    NotRunning,
    NotSupported,
    LongRunningOperationCancelled,
    LongRunningOperationFailed,
    Unauthorized,
    UniversalSecurityDisabled,
    ServicePrincipalAuthMissing,
    JobFailed,
    DeploymentFailed,
}

impl ErrorCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AlreadyExists => "AlreadyExists",
            Self::AlreadyRunning => "AlreadyRunning",
            Self::AuthenticationFailed => "AuthenticationFailed",
            Self::BadRequest => "BadRequest",
            Self::Conflict => "Conflict",
            Self::ContextLoadFailed => "ContextLoadFailed",
            Self::DuplicateGatewayName => "DuplicateGatewayName",
            Self::EncryptionFailed => "EncryptionFailed",
            Self::Forbidden => "Forbidden",
            Self::InvalidAccessMode => "InvalidAccessMode",
            Self::InvalidCertificate => "InvalidCertificate",
            Self::InvalidCertificatePath => "InvalidCertificatePath",
            Self::InvalidDefinitionPayload => "InvalidDefinitionPayload",
            Self::InvalidHostname => "InvalidHostname",
            Self::InvalidElementType => "InvalidElementType",
            Self::InvalidEntriesFormat => "InvalidEntriesFormat",
            Self::InvalidFormat => "InvalidFormat",
            Self::InvalidGuid => "InvalidGuid",
            Self::InvalidInput => "InvalidInput",
            Self::InvalidItemType => "InvalidItemType",
            Self::InvalidJson => "InvalidJson",
            Self::InvalidOperation => "InvalidOperation",
            Self::InvalidPath => "InvalidPath",
            Self::InvalidProperty => "InvalidProperty",
            Self::InvalidDeltaTable => "InvalidDeltaTable",
            Self::InvalidQueryFields => "InvalidQueryFields",
            Self::InvalidWorkspaceType => "InvalidWorkspaceType",
            Self::InvalidQuery => "InvalidQuery",
            Self::InternalServerError => "InternalServerError",
            Self::UnsupportedItemType => "UnsupportedItemType",
            Self::UnsupportedCommand => "UnsupportedCommand",
            Self::UnexpectedError => "UnexpectedError",
            Self::ItemDisplayNameAlreadyInUse => "ItemDisplayNameAlreadyInUse",
            Self::MaxRetriesExceeded => "MaxRetriesExceeded",
            Self::NotFound => "NotFound",
            Self::NotRunnable => "NotRunnable",
            Self::NotRunning => "NotRunning",
            Self::NotSupported => "NotSupported",
            Self::LongRunningOperationCancelled => "LongRunningOperationCancelled",
            Self::LongRunningOperationFailed => "LongRunningOperationFailed",
            Self::Unauthorized => "Unauthorized",
            Self::UniversalSecurityDisabled => "UniversalSecurityDisabled",
            Self::ServicePrincipalAuthMissing => "ServicePrincipalAuthMissing",
            Self::JobFailed => "JobFailed",
            Self::DeploymentFailed => "DeploymentFailed",
        }
    }

    pub fn exit_code(&self) -> i32 {
        match self {
            Self::AuthenticationFailed
            | Self::Unauthorized
            | Self::ServicePrincipalAuthMissing => EXIT_CODE_AUTHORIZATION_REQUIRED,
            _ => EXIT_CODE_ERROR,
        }
    }
}

#[derive(Debug, Error)]
#[error("x [{code}] {message}", code = .code.as_str())]
pub struct FabError {
    pub code: ErrorCode,
    pub message: String,
    pub status: Option<u16>,
}

impl FabError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            status: None,
        }
    }

    pub fn with_status(code: ErrorCode, status: u16, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            status: Some(status),
        }
    }

    pub fn exit_code(&self) -> i32 {
        self.code.exit_code()
    }

    pub fn from_http(status: u16, body: &str) -> Self {
        let parsed_msg = serde_json::from_str::<serde_json::Value>(body)
            .ok()
            .and_then(|v| {
                let err_code = v
                    .get("errorCode")
                    .or_else(|| v.get("error").and_then(|e| e.get("code")))
                    .and_then(|s| s.as_str())
                    .map(|s| s.to_string());
                let msg = v
                    .get("message")
                    .or_else(|| v.get("error").and_then(|e| e.get("message")))
                    .and_then(|s| s.as_str())
                    .map(|s| s.to_string());
                match (err_code, msg) {
                    (Some(c), Some(m)) => Some(format!("{}: {}", c, m)),
                    (None, Some(m)) => Some(m),
                    _ => None,
                }
            })
            .unwrap_or_else(|| {
                let trimmed = body.trim();
                if trimmed.is_empty() {
                    format!("HTTP {}", status)
                } else {
                    trimmed.chars().take(500).collect()
                }
            });

        let code = match status {
            400 => ErrorCode::BadRequest,
            401 => ErrorCode::Unauthorized,
            403 => ErrorCode::Forbidden,
            404 => ErrorCode::NotFound,
            409 => ErrorCode::Conflict,
            429 => ErrorCode::MaxRetriesExceeded,
            500..=599 => ErrorCode::InternalServerError,
            _ => ErrorCode::UnexpectedError,
        };
        Self::with_status(code, status, parsed_msg)
    }
}

pub type FabResult<T> = Result<T, FabError>;

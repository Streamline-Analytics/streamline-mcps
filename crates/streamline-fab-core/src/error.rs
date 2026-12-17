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
                    .or_else(|| v.pointer("/error/code"))
                    .or_else(|| v.pointer("/error/pbi.error/code"))
                    .and_then(|s| s.as_str())
                    .map(|s| s.to_string());
                let msg = v
                    .get("message")
                    .or_else(|| v.pointer("/error/message"))
                    .and_then(|s| s.as_str())
                    .map(|s| s.to_string());

                // Collect nested Power BI (`error.pbi.error.details[*].detail.value`) and Fabric (`moreDetails[*].message`) details
                let mut details: Vec<String> = Vec::new();
                if let Some(arr) = v.pointer("/error/pbi.error/details").and_then(|x| x.as_array()) {
                    for d in arr {
                        if let Some(val) = d
                            .pointer("/detail/value")
                            .or_else(|| d.get("message"))
                            .and_then(|s| s.as_str())
                        {
                            let t = val.trim();
                            if !t.is_empty() {
                                details.push(t.to_string());
                            }
                        }
                    }
                }
                if let Some(arr) = v
                    .get("moreDetails")
                    .or_else(|| v.pointer("/error/details"))
                    .and_then(|x| x.as_array())
                {
                    for d in arr {
                        if let Some(val) = d.get("message").and_then(|s| s.as_str()) {
                            let t = val.trim();
                            if !t.is_empty() {
                                details.push(t.to_string());
                            }
                        }
                    }
                }

                let base = match (err_code, msg) {
                    (Some(c), Some(m)) => format!("{}: {}", c, m),
                    (None, Some(m)) => m,
                    (Some(c), None) => c,
                    (None, None) => String::new(),
                };

                if !details.is_empty() {
                    let joined = details.join(" | ");
                    let combined = if base.is_empty() {
                        joined
                    } else {
                        format!("{} — {}", base, joined)
                    };
                    return Some(combined.chars().take(1200).collect());
                }

                let is_generic = base.is_empty()
                    || base.eq_ignore_ascii_case("BadRequest: Bad Request")
                    || base.eq_ignore_ascii_case("Bad Request");
                if is_generic {
                    let trimmed = body.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed.chars().take(1000).collect());
                    }
                }
                if base.is_empty() { None } else { Some(base) }
            })
            .unwrap_or_else(|| {
                let trimmed = body.trim();
                if trimmed.is_empty() {
                    format!("HTTP {}", status)
                } else {
                    trimmed.chars().take(1000).collect()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_http_surfaces_pbi_dax_details_and_fabric_more_details() {
        let pbi_body = r#"{"error":{"code":"DatasetExecuteQueriesError","pbi.error":{"code":"DatasetExecuteQueriesError","details":[{"code":"DetailsMessage","detail":{"type":1,"value":"Table 'Forward_Grain' does not exist."}}]}}}"#;
        let err = FabError::from_http(400, pbi_body);
        assert!(err.message.contains("Table 'Forward_Grain' does not exist."), "got: {}", err.message);

        let fabric_body = r#"{"errorCode":"BadRequest","message":"Bad Request","moreDetails":[{"errorCode":"InvalidInput","message":"Field X is required"}]}"#;
        let err2 = FabError::from_http(400, fabric_body);
        assert!(err2.message.contains("Field X is required"), "got: {}", err2.message);
    }
}

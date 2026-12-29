use std::fmt;

use serde::{Deserialize, Serialize};

/// Canonical `snake_case` server error codes defined by `kpwm-sync-v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// Malformed framing, UTF-8, JSON, duplicate keys, unknown op/fields, or schema error.
    BadRequest,
    /// Client requested an unsupported protocol version.
    UnsupportedVersion,
    /// Vault filename failed `VaultName` validation.
    InvalidVaultName,
    /// Requested vault does not exist on the server.
    NotFound,
    /// Vault or `body_bytes` exceeded the maximum vault size limit.
    TooLarge,
    /// Vault binary bytes were truncated or failed KDBX magic header validation.
    InvalidKdbx,
    /// Compare-and-swap `put` failed because the current server SHA-256 did not match.
    Conflict,
    /// Unexpected internal server failure (never leaks internal paths or details).
    InternalError,
}

impl ErrorCode {
    /// Return the canonical `snake_case` wire name for this error code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BadRequest => "bad_request",
            Self::UnsupportedVersion => "unsupported_version",
            Self::InvalidVaultName => "invalid_vault_name",
            Self::NotFound => "not_found",
            Self::TooLarge => "too_large",
            Self::InvalidKdbx => "invalid_kdbx",
            Self::Conflict => "conflict",
            Self::InternalError => "internal_error",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Errors returned by `kpwm-sync-v1` domain constructors, validators, and line codecs.
///
/// Every `Display` string is strictly static and never reflects raw vault bytes, untrusted
/// input strings, paths, or digests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProtocolError {
    /// Header line exceeded `MAX_HEADER_BYTES` (16 KiB inclusive of `\n`).
    HeaderTooLarge,
    /// Header line was empty, missing its trailing `\n`, or contained forbidden control bytes.
    InvalidFraming,
    /// Header line bytes were not valid UTF-8.
    InvalidUtf8,
    /// JSON header contained a duplicate object key at some nesting level.
    DuplicateKey,
    /// Header was not a valid JSON object matching the strict wire schema.
    InvalidJson,
    /// Client request `"op"` was not recognized.
    UnknownOperation,
    /// Server response `"type"` or push `"event"` was not recognized.
    UnknownMessageKind,
    /// Server `HelloOk` protocol version did not match `PROTOCOL_VERSION` (`1`).
    UnsupportedVersion,
    /// Vault filename violated `VaultName` validation rules.
    InvalidVaultName,
    /// SHA-256 digest was not 64 lowercase ASCII hexadecimal characters.
    InvalidVaultHash,
    /// `body_bytes` or `max_vault_bytes` was smaller than `MIN_KDBX_BYTES` (`12`).
    BodyTooSmall,
    /// `body_bytes` or `max_vault_bytes` exceeded `MAX_VAULT_BYTES` (64 MiB).
    BodyTooLarge,
    /// `GetOk` response had `size != body_bytes`.
    InconsistentBodySize,
    /// `VaultStat` violated its `exists` / `sha256` / `size` / `mtime` consistency invariant.
    InvalidVaultStat,
    /// Vault bytes were shorter than 12 bytes or lacked a valid KDBX signature.
    InvalidKdbxHeader,
    /// `HelloOk` `server_version` failed printable-ASCII length or whitespace validation.
    InvalidServerVersion,
    /// `HelloOk` `features` exceeded limits, contained duplicates, or had an invalid name.
    InvalidFeatureList,
    /// `Error` `message` was empty, too long, or contained Unicode control characters.
    InvalidErrorMessage,
    /// `Error` `current` field did not match the `ErrorCode::Conflict` presence requirement.
    InvalidErrorPayload,
}

impl ProtocolError {
    /// Return the canonical `snake_case` identifier for this protocol error.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HeaderTooLarge => "header_too_large",
            Self::InvalidFraming => "invalid_framing",
            Self::InvalidUtf8 => "invalid_utf8",
            Self::DuplicateKey => "duplicate_key",
            Self::InvalidJson => "invalid_json",
            Self::UnknownOperation => "unknown_operation",
            Self::UnknownMessageKind => "unknown_message_kind",
            Self::UnsupportedVersion => "unsupported_version",
            Self::InvalidVaultName => "invalid_vault_name",
            Self::InvalidVaultHash => "invalid_vault_hash",
            Self::BodyTooSmall => "body_too_small",
            Self::BodyTooLarge => "body_too_large",
            Self::InconsistentBodySize => "inconsistent_body_size",
            Self::InvalidVaultStat => "invalid_vault_stat",
            Self::InvalidKdbxHeader => "invalid_kdbx_header",
            Self::InvalidServerVersion => "invalid_server_version",
            Self::InvalidFeatureList => "invalid_feature_list",
            Self::InvalidErrorMessage => "invalid_error_message",
            Self::InvalidErrorPayload => "invalid_error_payload",
        }
    }

    /// Map a client-side parsing/validation error to the wire [`ErrorCode`] the server should return.
    #[must_use]
    pub const fn to_error_code(self) -> ErrorCode {
        match self {
            Self::InvalidVaultName => ErrorCode::InvalidVaultName,
            Self::BodyTooLarge => ErrorCode::TooLarge,
            Self::BodyTooSmall | Self::InvalidKdbxHeader => ErrorCode::InvalidKdbx,
            Self::UnsupportedVersion => ErrorCode::UnsupportedVersion,
            Self::HeaderTooLarge
            | Self::InvalidFraming
            | Self::InvalidUtf8
            | Self::DuplicateKey
            | Self::InvalidJson
            | Self::UnknownOperation
            | Self::UnknownMessageKind
            | Self::InvalidVaultHash
            | Self::InconsistentBodySize
            | Self::InvalidVaultStat
            | Self::InvalidServerVersion
            | Self::InvalidFeatureList
            | Self::InvalidErrorMessage
            | Self::InvalidErrorPayload => ErrorCode::BadRequest,
        }
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::HeaderTooLarge => "protocol header exceeds maximum byte length",
            Self::InvalidFraming => "invalid header line framing or forbidden control byte",
            Self::InvalidUtf8 => "header line is not valid UTF-8",
            Self::DuplicateKey => "duplicate JSON object key in header",
            Self::InvalidJson => "malformed JSON header or schema violation",
            Self::UnknownOperation => "unknown client request operation",
            Self::UnknownMessageKind => "unknown server response type or push event",
            Self::UnsupportedVersion => "unsupported protocol version",
            Self::InvalidVaultName => "invalid vault name",
            Self::InvalidVaultHash => "invalid vault SHA-256 hash format",
            Self::BodyTooSmall => "vault body size is below minimum KDBX header size",
            Self::BodyTooLarge => "vault body size exceeds maximum allowed size",
            Self::InconsistentBodySize => "get response size does not match body_bytes",
            Self::InvalidVaultStat => "inconsistent vault stat metadata",
            Self::InvalidKdbxHeader => "invalid or truncated KDBX header",
            Self::InvalidServerVersion => "invalid server version string",
            Self::InvalidFeatureList => "invalid or duplicate server feature list",
            Self::InvalidErrorMessage => "invalid error message text",
            Self::InvalidErrorPayload => "invalid error payload current field",
        };
        f.write_str(message)
    }
}

impl std::error::Error for ProtocolError {}

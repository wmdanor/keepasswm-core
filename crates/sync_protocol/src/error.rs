use std::fmt;

/// Canonical server error codes defined by `kpwm-sync-v1` (`keepasswm.sync.v1.ErrorCode`).
///
/// `ERROR_CODE_UNSPECIFIED` (`0`) is intentionally unrepresentable in this domain enum and is
/// rejected during wire decoding with [`ProtocolError::InvalidErrorCode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    /// Malformed framing, Protobuf decode failure, missing/unknown op, or schema violation.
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
    /// Return the canonical `snake_case` name for this error code.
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

    /// Return the canonical Protobuf enum wire value (`1..=8`) from `proto/sync_v1.proto`.
    #[must_use]
    pub const fn to_proto_i32(self) -> i32 {
        match self {
            Self::BadRequest => 1,
            Self::UnsupportedVersion => 2,
            Self::InvalidVaultName => 3,
            Self::NotFound => 4,
            Self::TooLarge => 5,
            Self::InvalidKdbx => 6,
            Self::Conflict => 7,
            Self::InternalError => 8,
        }
    }

    /// Decode a Protobuf `ErrorCode` enum wire integer (`1..=8`), rejecting `0` (`UNSPECIFIED`)
    /// and any unrecognized enum value.
    ///
    /// # Errors
    /// Returns [`ProtocolError::InvalidErrorCode`] if `raw` is not in `1..=8`.
    pub const fn from_proto_i32(raw: i32) -> Result<Self, ProtocolError> {
        match raw {
            1 => Ok(Self::BadRequest),
            2 => Ok(Self::UnsupportedVersion),
            3 => Ok(Self::InvalidVaultName),
            4 => Ok(Self::NotFound),
            5 => Ok(Self::TooLarge),
            6 => Ok(Self::InvalidKdbx),
            7 => Ok(Self::Conflict),
            8 => Ok(Self::InternalError),
            _ => Err(ProtocolError::InvalidErrorCode),
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Errors returned by `kpwm-sync-v1` domain constructors, validators, and Protobuf codecs.
///
/// Every `Display` string is strictly static and never reflects raw vault bytes, untrusted
/// input strings, paths, or digests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProtocolError {
    /// Header length prefix or payload exceeded `MAX_HEADER_BYTES` (16 KiB).
    HeaderTooLarge,
    /// Frame prefix was truncated, declared zero length, mismatched payload length, or payload was empty.
    InvalidFraming,
    /// Header bytes were not valid Protobuf wire format (including invalid UTF-8 strings).
    InvalidProtobuf,
    /// `ClientFrame` omitted its `request` `oneof` or carried an unrecognized operation tag.
    UnknownOperation,
    /// `ServerFrame` omitted its `payload` `oneof` or carried an unrecognized message tag.
    UnknownMessageKind,
    /// `ServerFrame.id` was missing on a response that requires it or present on a push event.
    InvalidResponseId,
    /// `ErrorResponse.code` was `ERROR_CODE_UNSPECIFIED` (`0`) or an unknown enum value.
    InvalidErrorCode,
    /// Server `HelloOk` protocol version did not match `PROTOCOL_VERSION` (`1`).
    UnsupportedVersion,
    /// Vault filename violated `VaultName` validation rules.
    InvalidVaultName,
    /// SHA-256 digest was not exact 32 raw bytes or 64 lowercase ASCII hex characters.
    InvalidVaultHash,
    /// `body_bytes` or `max_vault_bytes` was smaller than `MIN_KDBX_BYTES` (`12`).
    BodyTooSmall,
    /// `body_bytes` or `max_vault_bytes` exceeded `MAX_VAULT_BYTES` (64 MiB).
    BodyTooLarge,
    /// `GetOk` response had `size != body_bytes`.
    InconsistentBodySize,
    /// `VaultStat` was missing where required or violated its `exists`/`sha256`/`size`/`mtime` invariant.
    InvalidVaultStat,
    /// Vault bytes were shorter than 12 bytes or lacked a valid KDBX signature.
    InvalidKdbxHeader,
    /// `HelloOk` `server_version` failed printable-ASCII length or whitespace validation.
    InvalidServerVersion,
    /// `HelloOk` `features` exceeded limits, contained duplicates, or had an invalid name.
    InvalidFeatureList,
    /// `Error` `message` failed printable-ASCII length or whitespace validation.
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
            Self::InvalidProtobuf => "invalid_protobuf",
            Self::UnknownOperation => "unknown_operation",
            Self::UnknownMessageKind => "unknown_message_kind",
            Self::InvalidResponseId => "invalid_response_id",
            Self::InvalidErrorCode => "invalid_error_code",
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
            | Self::InvalidProtobuf
            | Self::UnknownOperation
            | Self::UnknownMessageKind
            | Self::InvalidResponseId
            | Self::InvalidErrorCode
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
            Self::InvalidFraming => "invalid binary frame prefix or empty header payload",
            Self::InvalidProtobuf => "malformed Protobuf header wire payload",
            Self::UnknownOperation => "missing or unknown client request operation",
            Self::UnknownMessageKind => "missing or unknown server response or event payload",
            Self::InvalidResponseId => "invalid presence of server frame request id",
            Self::InvalidErrorCode => "unspecified or unknown server error code",
            Self::UnsupportedVersion => "unsupported protocol version",
            Self::InvalidVaultName => "invalid vault name",
            Self::InvalidVaultHash => "invalid vault SHA-256 hash",
            Self::BodyTooSmall => "vault body size is below minimum KDBX header size",
            Self::BodyTooLarge => "vault body size exceeds maximum allowed size",
            Self::InconsistentBodySize => "get response size does not match body_bytes",
            Self::InvalidVaultStat => "missing or inconsistent vault stat metadata",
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

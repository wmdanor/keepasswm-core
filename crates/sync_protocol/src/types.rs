use std::collections::BTreeSet;
use std::fmt::{self, Write as _};

use serde::de::{self, Deserializer};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};

use crate::codec::{JsonObject, NullableField, deserialize_present_nullable};
use crate::error::{ErrorCode, ProtocolError};

/// Wire protocol identifier (`kpwm-sync-v1`).
pub const PROTOCOL_NAME: &str = "kpwm-sync-v1";

/// Supported `kpwm-sync-v1` protocol version integer.
pub const PROTOCOL_VERSION: u32 = 1;

/// Maximum wire length of any JSON header line in bytes, inclusive of the trailing `\n`.
pub const MAX_HEADER_BYTES: usize = 16_384;

/// Minimum accepted `.kdbx` binary body size (4-byte primary sig + 4-byte secondary sig + 4-byte version).
pub const MIN_KDBX_BYTES: u64 = 12;

/// Maximum accepted `.kdbx` binary body size (64 MiB).
pub const MAX_VAULT_BYTES: u64 = 67_108_864;

/// Maximum ASCII byte length of a [`VaultName`].
pub const MAX_VAULT_NAME_BYTES: usize = 128;

/// Maximum ASCII byte length of `HelloOk::server_version`.
pub const MAX_SERVER_VERSION_BYTES: usize = 64;

/// Maximum number of feature identifiers advertised in `HelloOk::features`.
pub const MAX_FEATURES: usize = 32;

/// Maximum ASCII byte length of a single feature identifier in `HelloOk::features`.
pub const MAX_FEATURE_NAME_BYTES: usize = 64;

/// Maximum printable ASCII byte length of `ServerMessage::Error::message`.
pub const MAX_ERROR_MESSAGE_BYTES: usize = 256;

/// `KeePass` primary file signature bytes (`0x9AA2D903` little-endian).
pub const KDBX_PRIMARY_SIGNATURE: [u8; 4] = [0x03, 0xD9, 0xA2, 0x9A];

/// KDBX 3 / KDBX 4 release secondary signature bytes (`0xB54BFB67` little-endian).
pub const KDBX_SECONDARY_SIGNATURE_V3_V4: [u8; 4] = [0x67, 0xFB, 0x4B, 0xB5];

/// KDBX 2 pre-release secondary signature bytes (`0xB54BFB66` little-endian).
pub const KDBX_SECONDARY_SIGNATURE_V2: [u8; 4] = [0x66, 0xFB, 0x4B, 0xB5];

/// Client-chosen unsigned 64-bit request correlation identifier echoed in responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RequestId(u64);

impl RequestId {
    /// Construct a [`RequestId`] from an unsigned 64-bit integer.
    #[must_use]
    pub const fn new(id: u64) -> Self {
        Self(id)
    }

    /// Return the underlying unsigned 64-bit identifier.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Validated flat `.kdbx` vault filename matching `^[A-Za-z0-9][A-Za-z0-9._-]*\.kdbx$`
/// with length `<= 128` bytes and no `".."` substring.
///
/// Guarantees that path separators, parent traversals, and leading-dot hidden entries
/// (such as `.backups/` and `.keepasswm-syncd.lock`) are permanently unrepresentable.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VaultName(String);

impl VaultName {
    /// Validate and construct a [`VaultName`].
    ///
    /// # Errors
    /// Returns [`ProtocolError::InvalidVaultName`] if `raw` fails length, character set,
    /// leading-alphanumeric, `.kdbx` suffix, or `".."` checks.
    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        let bytes = raw.as_bytes();
        let Some(&first) = bytes.first() else {
            return Err(ProtocolError::InvalidVaultName);
        };
        if bytes.len() > MAX_VAULT_NAME_BYTES
            || !first.is_ascii_alphanumeric()
            || !bytes.ends_with(b".kdbx")
            || raw.contains("..")
            || !bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(ProtocolError::InvalidVaultName);
        }
        Ok(Self(raw.to_owned()))
    }

    /// Borrow the validated vault filename as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for VaultName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for VaultName {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for VaultName {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(|_| de::Error::custom("invalid vault name"))
    }
}

/// Canonical 32-byte SHA-256 hash of an encrypted `.kdbx` file (`^[0-9a-f]{64}$` on the wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VaultHash([u8; 32]);

impl VaultHash {
    /// Construct a [`VaultHash`] from 32 raw SHA-256 bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Parse a canonical 64-character lowercase ASCII hexadecimal SHA-256 hash.
    ///
    /// # Errors
    /// Returns [`ProtocolError::InvalidVaultHash`] if `raw` does not match `^[0-9a-f]{64}$`.
    pub fn parse_hex(raw: &str) -> Result<Self, ProtocolError> {
        let bytes = raw.as_bytes();
        let (pairs, remainder) = bytes.as_chunks::<2>();
        if pairs.len() != 32 || !remainder.is_empty() {
            return Err(ProtocolError::InvalidVaultHash);
        }
        if !bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(ProtocolError::InvalidVaultHash);
        }
        let mut out = [0_u8; 32];
        for (dst, pair) in out.iter_mut().zip(pairs) {
            let pair_str =
                std::str::from_utf8(pair).map_err(|_| ProtocolError::InvalidVaultHash)?;
            *dst = u8::from_str_radix(pair_str, 16).map_err(|_| ProtocolError::InvalidVaultHash)?;
        }
        Ok(Self(out))
    }

    /// Return the underlying 32 raw SHA-256 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encode as a 64-character lowercase ASCII hexadecimal string.
    #[must_use]
    pub fn to_hex_string(self) -> String {
        let mut out = String::with_capacity(64);
        for byte in self.0 {
            let _ = write!(&mut out, "{byte:02x}");
        }
        out
    }
}

impl fmt::Display for VaultHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex_string())
    }
}

impl Serialize for VaultHash {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_hex_string())
    }
}

impl<'de> Deserialize<'de> for VaultHash {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse_hex(&raw).map_err(|_| de::Error::custom("expected 64 lowercase hex characters"))
    }
}

/// Validated binary vault body byte count constrained to `[MIN_KDBX_BYTES, MAX_VAULT_BYTES]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BodyBytes(u64);

impl BodyBytes {
    /// Minimum valid KDBX body length (`12` bytes).
    pub const MIN: Self = Self(MIN_KDBX_BYTES);

    /// Maximum valid vault body length (`67_108_864` bytes, 64 MiB).
    pub const MAX: Self = Self(MAX_VAULT_BYTES);

    /// Validate and construct a [`BodyBytes`] length.
    ///
    /// # Errors
    /// Returns [`ProtocolError::BodyTooSmall`] when `bytes < MIN_KDBX_BYTES`, or
    /// [`ProtocolError::BodyTooLarge`] when `bytes > MAX_VAULT_BYTES`.
    pub const fn new(bytes: u64) -> Result<Self, ProtocolError> {
        if bytes < MIN_KDBX_BYTES {
            Err(ProtocolError::BodyTooSmall)
        } else if bytes > MAX_VAULT_BYTES {
            Err(ProtocolError::BodyTooLarge)
        } else {
            Ok(Self(bytes))
        }
    }

    /// Return the underlying validated byte count.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl Serialize for BodyBytes {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_u64(self.0)
    }
}

impl<'de> Deserialize<'de> for BodyBytes {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = u64::deserialize(deserializer)?;
        Self::new(raw).map_err(|_| de::Error::custom("body_bytes outside allowed range"))
    }
}

/// Consistent vault presence and metadata snapshot carried in `stat`, `put`, `subscribe`,
/// `conflict`, and `changed` frames.
///
/// The wire invariant (`exists == false => sha256 == null && size == 0 && mtime == 0`;
/// `exists == true => sha256 != null`) is enforced by construction.
///
/// Untrusted wire frames must always be decoded through [`crate::parse_client_request_line`]
/// or [`crate::parse_server_message_line`] so framing, duplicate-key, and float checks run
/// before domain deserialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultStat {
    /// Vault does not currently exist on the server.
    Missing,
    /// Vault exists on the server with the reported ciphertext digest, byte size, and mtime.
    Present {
        /// SHA-256 digest of the encrypted `.kdbx` bytes.
        sha256: VaultHash,
        /// File size in bytes.
        size: u64,
        /// Last modification time as whole UTC Unix epoch seconds.
        mtime: i64,
    },
}

impl VaultStat {
    /// Construct a [`VaultStat`] from raw wire components, enforcing the consistency invariant.
    ///
    /// # Errors
    /// Returns [`ProtocolError::InvalidVaultStat`] if `exists == false` has a non-null hash or
    /// non-zero size/mtime, or if `exists == true` lacks a `sha256` hash.
    pub const fn from_parts(
        exists: bool,
        sha256: Option<VaultHash>,
        size: u64,
        mtime: i64,
    ) -> Result<Self, ProtocolError> {
        match (exists, sha256) {
            (false, None) if size == 0 && mtime == 0 => Ok(Self::Missing),
            (true, Some(sha256)) => Ok(Self::Present {
                sha256,
                size,
                mtime,
            }),
            (false, None | Some(_)) | (true, None) => Err(ProtocolError::InvalidVaultStat),
        }
    }

    /// Returns `true` when the vault exists on the server.
    #[must_use]
    pub const fn exists(&self) -> bool {
        match self {
            Self::Missing => false,
            Self::Present { .. } => true,
        }
    }

    /// Return the ciphertext SHA-256 hash when present, or `None` when missing.
    #[must_use]
    pub const fn sha256(&self) -> Option<VaultHash> {
        match *self {
            Self::Missing => None,
            Self::Present { sha256, .. } => Some(sha256),
        }
    }

    /// Return the file size in bytes (`0` when missing).
    #[must_use]
    pub const fn size(&self) -> u64 {
        match *self {
            Self::Missing => 0,
            Self::Present { size, .. } => size,
        }
    }

    /// Return the modification time in whole UTC Unix seconds (`0` when missing).
    #[must_use]
    pub const fn mtime(&self) -> i64 {
        match *self {
            Self::Missing => 0,
            Self::Present { mtime, .. } => mtime,
        }
    }
}

impl Serialize for VaultStat {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        #[derive(Serialize)]
        struct WireVaultStat {
            exists: bool,
            sha256: Option<VaultHash>,
            size: u64,
            mtime: i64,
        }

        let wire = WireVaultStat {
            exists: self.exists(),
            sha256: self.sha256(),
            size: self.size(),
            mtime: self.mtime(),
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for VaultStat {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            exists: bool,
            #[serde(default, deserialize_with = "deserialize_present_nullable")]
            sha256: NullableField<VaultHash>,
            size: u64,
            mtime: i64,
        }

        let raw = JsonObject::<Raw>::deserialize(deserializer)?.into_inner();
        let sha256 = raw.sha256.into_present("sha256")?;
        Self::from_parts(raw.exists, sha256, raw.size, raw.mtime)
            .map_err(|_| de::Error::custom("inconsistent vault stat metadata"))
    }
}

/// Client-to-server request frame header (`kpwm-sync-v1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientRequest {
    /// Protocol version handshake (`op: "hello"`).
    Hello {
        /// Request correlation identifier.
        id: RequestId,
        /// Requested protocol version (server checks against [`PROTOCOL_VERSION`]).
        v: u32,
    },
    /// Liveness check (`op: "ping"`).
    Ping {
        /// Request correlation identifier.
        id: RequestId,
    },
    /// Query current vault metadata without transferring ciphertext (`op: "stat"`).
    Stat {
        /// Request correlation identifier.
        id: RequestId,
        /// Target vault filename.
        vault: VaultName,
    },
    /// Download the latest encrypted `.kdbx` vault (`op: "get"`).
    Get {
        /// Request correlation identifier.
        id: RequestId,
        /// Target vault filename.
        vault: VaultName,
    },
    /// Compare-and-swap vault upload (`op: "put"`), followed immediately by `body_bytes` raw bytes.
    Put {
        /// Request correlation identifier.
        id: RequestId,
        /// Target vault filename.
        vault: VaultName,
        /// Expected current ciphertext SHA-256 (`None` requires initial creation of a missing vault).
        expected_sha256: Option<VaultHash>,
        /// Exact raw byte length of the encrypted `.kdbx` payload following the header line.
        body_bytes: BodyBytes,
    },
    /// Subscribe this session to unsolicited `changed` push events for `vault` (`op: "subscribe"`).
    Subscribe {
        /// Request correlation identifier.
        id: RequestId,
        /// Target vault filename.
        vault: VaultName,
    },
    /// Unsubscribe this session from push events for `vault` (`op: "unsubscribe"`).
    Unsubscribe {
        /// Request correlation identifier.
        id: RequestId,
        /// Target vault filename.
        vault: VaultName,
    },
}

impl ClientRequest {
    /// Return the request correlation [`RequestId`].
    #[must_use]
    pub const fn id(&self) -> RequestId {
        match *self {
            Self::Hello { id, .. }
            | Self::Ping { id }
            | Self::Stat { id, .. }
            | Self::Get { id, .. }
            | Self::Put { id, .. }
            | Self::Subscribe { id, .. }
            | Self::Unsubscribe { id, .. } => id,
        }
    }

    /// Return the trailing binary body length (`Some` only for [`ClientRequest::Put`]).
    #[must_use]
    pub const fn body_bytes(&self) -> Option<BodyBytes> {
        match *self {
            Self::Put { body_bytes, .. } => Some(body_bytes),
            Self::Hello { .. }
            | Self::Ping { .. }
            | Self::Stat { .. }
            | Self::Get { .. }
            | Self::Subscribe { .. }
            | Self::Unsubscribe { .. } => None,
        }
    }
}

/// Server-to-client response or unsolicited push event header (`kpwm-sync-v1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerMessage {
    /// Successful handshake response (`ok: true, type: "hello"`).
    HelloOk {
        /// Echoed request correlation identifier.
        id: RequestId,
        /// Negotiated protocol version (must equal [`PROTOCOL_VERSION`]).
        v: u32,
        /// Printable ASCII server implementation identifier (`1..=64` bytes).
        server_version: String,
        /// Maximum vault size accepted by this server (`MIN_KDBX_BYTES..=MAX_VAULT_BYTES`).
        max_vault_bytes: BodyBytes,
        /// Unique lowercase feature tags supported by this server (`0..=32` entries).
        features: Vec<String>,
    },
    /// Successful ping response (`ok: true, type: "pong"`).
    Pong {
        /// Echoed request correlation identifier.
        id: RequestId,
    },
    /// Successful `stat`, `put`, or `subscribe` response (`ok: true, type: "stat"`).
    StatOk {
        /// Echoed request correlation identifier.
        id: RequestId,
        /// Current vault presence and metadata.
        stat: VaultStat,
    },
    /// Successful `unsubscribe` response (`ok: true, type: "unsubscribe"`).
    UnsubscribeOk {
        /// Echoed request correlation identifier.
        id: RequestId,
    },
    /// Successful `get` response (`ok: true, type: "get"`), followed by `body_bytes` raw bytes.
    ///
    /// On the wire, both `"size"` and `"body_bytes"` are transmitted and required to be equal.
    GetOk {
        /// Echoed request correlation identifier.
        id: RequestId,
        /// SHA-256 digest of the encrypted `.kdbx` bytes that follow.
        sha256: VaultHash,
        /// Last modification time as whole UTC Unix epoch seconds.
        mtime: i64,
        /// Exact raw byte length of the encrypted `.kdbx` payload (also emitted as `"size"`).
        body_bytes: BodyBytes,
    },
    /// Error response (`ok: false`).
    Error {
        /// Echoed request correlation identifier (`None` when the request ID could not be parsed).
        id: Option<RequestId>,
        /// Machine-readable `snake_case` error code.
        error: ErrorCode,
        /// Bounded printable ASCII static error description (`1..=256` bytes, no leading/trailing space).
        message: String,
        /// Winning server vault state; present if and only if `error == ErrorCode::Conflict`.
        current: Option<VaultStat>,
    },
    /// Unsolicited push event notifying subscribed clients of a vault update (`event: "changed"`).
    Changed {
        /// Updated vault filename.
        vault: VaultName,
        /// New vault presence and metadata snapshot.
        stat: VaultStat,
    },
    /// Unsolicited keepalive push event (`event: "heartbeat"`).
    Heartbeat,
}

impl ServerMessage {
    /// Return the echoed [`RequestId`], or `None` for push events and id-less errors.
    #[must_use]
    pub const fn id(&self) -> Option<RequestId> {
        match *self {
            Self::HelloOk { id, .. }
            | Self::Pong { id }
            | Self::StatOk { id, .. }
            | Self::UnsubscribeOk { id }
            | Self::GetOk { id, .. } => Some(id),
            Self::Error { id, .. } => id,
            Self::Changed { .. } | Self::Heartbeat => None,
        }
    }

    /// Return the trailing binary body length (`Some` only for [`ServerMessage::GetOk`]).
    #[must_use]
    pub const fn body_bytes(&self) -> Option<BodyBytes> {
        match *self {
            Self::GetOk { body_bytes, .. } => Some(body_bytes),
            Self::HelloOk { .. }
            | Self::Pong { .. }
            | Self::StatOk { .. }
            | Self::UnsubscribeOk { .. }
            | Self::Error { .. }
            | Self::Changed { .. }
            | Self::Heartbeat => None,
        }
    }

    /// Returns `true` when this message is an unsolicited server push event.
    #[must_use]
    pub const fn is_event(&self) -> bool {
        match self {
            Self::Changed { .. } | Self::Heartbeat => true,
            Self::HelloOk { .. }
            | Self::Pong { .. }
            | Self::StatOk { .. }
            | Self::UnsubscribeOk { .. }
            | Self::GetOk { .. }
            | Self::Error { .. } => false,
        }
    }
}

/// Validate that `bytes` begins with a valid 12-byte KDBX magic header (KDBX 2, 3, or 4).
///
/// Rejects empty slices, payloads shorter than 12 bytes, legacy `KeePass` 1.x `.kdb` files,
/// and arbitrary non-KDBX binary data.
///
/// # Errors
/// Returns [`ProtocolError::InvalidKdbxHeader`] if the length or magic signatures are invalid.
pub const fn validate_kdbx_header(bytes: &[u8]) -> Result<(), ProtocolError> {
    match bytes {
        [s0, s1, s2, s3, t0, t1, t2, t3, _, _, _, _, ..] => {
            let primary = [*s0, *s1, *s2, *s3];
            let secondary = [*t0, *t1, *t2, *t3];
            if matches!(primary, KDBX_PRIMARY_SIGNATURE)
                && matches!(
                    secondary,
                    KDBX_SECONDARY_SIGNATURE_V3_V4 | KDBX_SECONDARY_SIGNATURE_V2
                )
            {
                Ok(())
            } else {
                Err(ProtocolError::InvalidKdbxHeader)
            }
        }
        _ => Err(ProtocolError::InvalidKdbxHeader),
    }
}

fn is_trimmed_printable_ascii(raw: &str, max_bytes: usize) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= max_bytes
        && !bytes.starts_with(b" ")
        && !bytes.ends_with(b" ")
        && bytes.iter().all(|b| (0x20..=0x7E).contains(b))
}

pub(crate) fn validate_server_version(raw: &str) -> Result<(), ProtocolError> {
    if !is_trimmed_printable_ascii(raw, MAX_SERVER_VERSION_BYTES) {
        return Err(ProtocolError::InvalidServerVersion);
    }
    Ok(())
}

pub(crate) fn validate_features(features: &[String]) -> Result<(), ProtocolError> {
    if features.len() > MAX_FEATURES {
        return Err(ProtocolError::InvalidFeatureList);
    }
    let mut seen = BTreeSet::new();
    for feature in features {
        let bytes = feature.as_bytes();
        let Some(&first) = bytes.first() else {
            return Err(ProtocolError::InvalidFeatureList);
        };
        if bytes.len() > MAX_FEATURE_NAME_BYTES
            || !matches!(first, b'a'..=b'z' | b'0'..=b'9')
            || !bytes
                .iter()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
            || !seen.insert(feature.as_str())
        {
            return Err(ProtocolError::InvalidFeatureList);
        }
    }
    Ok(())
}

pub(crate) fn validate_error_message(raw: &str) -> Result<(), ProtocolError> {
    if !is_trimmed_printable_ascii(raw, MAX_ERROR_MESSAGE_BYTES) {
        return Err(ProtocolError::InvalidErrorMessage);
    }
    Ok(())
}

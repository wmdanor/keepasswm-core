use std::fmt;

use ctutils::CtEq;
use sha2::{Digest, Sha256};

use crate::error::VerifyError;

/// Specification version implemented by this verifier (`rules/release-signing.md`).
pub const SIGNING_SPEC_VERSION: u32 = 1;

/// Maximum accepted raw byte size for `root.json` (256 KiB).
pub const MAX_ROOT_BYTES: usize = 256 * 1024;

/// Maximum accepted raw byte size for `timestamp.json` (128 KiB).
pub const MAX_TIMESTAMP_BYTES: usize = 128 * 1024;

/// Maximum accepted raw byte size for `snapshot.json` (256 KiB).
pub const MAX_SNAPSHOT_BYTES: usize = 256 * 1024;

/// Maximum accepted raw byte size for `targets.json` (512 KiB).
pub const MAX_TARGETS_BYTES: usize = 512 * 1024;

/// Maximum sequential root rotation steps accepted in a single update cycle.
pub const MAX_ROOT_ROTATIONS: usize = 32;

/// Maximum byte length accepted for a normalized relative POSIX target path.
pub const MAX_TARGET_PATH_BYTES: usize = 512;

/// Caller-supplied UTC Unix timestamp in whole seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnixSeconds(i64);

impl UnixSeconds {
    /// Construct a UTC Unix timestamp in whole seconds.
    #[must_use]
    pub const fn new(seconds: i64) -> Self {
        Self(seconds)
    }

    /// Return the underlying signed 64-bit Unix timestamp in seconds.
    #[must_use]
    pub const fn get(self) -> i64 {
        self.0
    }
}

/// SHA-256 digest (32 bytes) represented externally as 64 lowercase ASCII hex characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sha256Hex([u8; 32]);

impl Sha256Hex {
    /// Parse a strict 64-character lowercase ASCII hex SHA-256 digest.
    ///
    /// # Errors
    /// Returns [`VerifyError::InvalidDigest`] if `hex` is not 64 lowercase ASCII hex chars.
    pub fn parse(hex: &str) -> Result<Self, VerifyError> {
        let mut bytes = [0_u8; 32];
        let decoded =
            base16ct::lower::decode(hex, &mut bytes).map_err(|_| VerifyError::InvalidDigest)?;
        if decoded.len() != 32 {
            return Err(VerifyError::InvalidDigest);
        }
        Ok(Self(bytes))
    }

    /// Compute the SHA-256 digest of `data`.
    #[must_use]
    pub fn digest_bytes(data: &[u8]) -> Self {
        let digest = Sha256::digest(data);
        let mut bytes = [0_u8; 32];
        bytes.copy_from_slice(&digest);
        Self(bytes)
    }

    /// Constant-time digest comparison via `ctutils::CtEq`.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.0.as_slice().ct_eq(other.0.as_slice()))
    }

    /// Format as a 64-character lowercase ASCII hex string.
    #[must_use]
    pub fn to_hex_string(&self) -> String {
        base16ct::lower::encode_string(&self.0)
    }
}

/// TUF key identifier (`SHA-256` of OLPC Canonical JSON of the key object).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyId(Sha256Hex);

impl KeyId {
    /// Parse a strict 64-character lowercase ASCII hex key ID.
    ///
    /// # Errors
    /// Returns [`VerifyError::InvalidKeyId`] if `hex` is not 64 lowercase ASCII hex chars.
    pub fn parse(hex: &str) -> Result<Self, VerifyError> {
        Sha256Hex::parse(hex)
            .map(Self)
            .map_err(|_| VerifyError::InvalidKeyId)
    }

    /// Construct a `KeyId` directly from a computed SHA-256 digest.
    #[must_use]
    pub const fn from_sha256(digest: Sha256Hex) -> Self {
        Self(digest)
    }

    /// Access the underlying SHA-256 digest.
    #[must_use]
    pub const fn as_sha256(&self) -> &Sha256Hex {
        &self.0
    }
}

/// Isolated `KeePassWM` TUF release channel (`stable` vs `preview`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Channel {
    /// Production release channel (`stable`).
    Stable,
    /// Opt-in preview channel (`preview`).
    Preview,
}

impl Channel {
    /// Parse a channel string (`"stable"` or `"preview"`).
    ///
    /// # Errors
    /// Returns [`VerifyError::ChannelMismatch`] for any other string.
    pub fn parse(value: &str) -> Result<Self, VerifyError> {
        match value {
            "stable" => Ok(Self::Stable),
            "preview" => Ok(Self::Preview),
            _ => Err(VerifyError::ChannelMismatch),
        }
    }

    /// Return the canonical string representation (`"stable"` or `"preview"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Preview => "preview",
        }
    }
}

/// Independent post-quantum mathematical signature families required by Policy v1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PqFamily {
    /// Module-lattice family (NIST FIPS 204 `ML-DSA-87`).
    Lattice,
    /// Stateless hash-based family (NIST FIPS 205 `SLH-DSA-SHAKE-256s`).
    HashBased,
}

/// Allowlisted Policy v1 TUF signature schemes (`rules/release-signing.md` Section 3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyScheme {
    /// TAP 21 v1 pure FIPS 204 `ML-DSA-87` (`keytype: "ml-dsa"`, `scheme: "ml-dsa-87/1"`).
    MlDsa87V1,
    /// `KeePassWM` TAP 9 extension pure FIPS 205 `SLH-DSA-SHAKE-256s`
    /// (`keytype: "kpwm-slh-dsa"`, `scheme: "kpwm-slh-dsa-shake-256s/1"`).
    KpwmSlhDsaShake256sV1,
}

impl KeyScheme {
    /// Return the independent PQ mathematical family for this scheme.
    #[must_use]
    pub const fn family(self) -> PqFamily {
        match self {
            Self::MlDsa87V1 => PqFamily::Lattice,
            Self::KpwmSlhDsaShake256sV1 => PqFamily::HashBased,
        }
    }
}

/// Positive TUF metadata version number (`>= 1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TufVersion(u64);

impl TufVersion {
    /// Construct a validated positive TUF version (`>= 1`).
    ///
    /// # Errors
    /// Returns [`VerifyError::InvalidVersionNumber`] if `value == 0`.
    pub const fn new(value: u64) -> Result<Self, VerifyError> {
        if value == 0 {
            return Err(VerifyError::InvalidVersionNumber);
        }
        Ok(Self(value))
    }

    /// Return the underlying `u64` version number.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Return `self + 1`, failing closed on overflow.
    ///
    /// # Errors
    /// Returns [`VerifyError::InvalidVersionNumber`] on `u64::MAX` overflow.
    pub const fn checked_next(self) -> Result<Self, VerifyError> {
        match self.0.checked_add(1) {
            Some(next) => Ok(Self(next)),
            None => Err(VerifyError::InvalidVersionNumber),
        }
    }
}

/// Positive globally monotonic build counter (`>= 1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MonotonicBuild(u64);

impl MonotonicBuild {
    /// Construct a validated positive monotonic build number (`>= 1`).
    ///
    /// # Errors
    /// Returns [`VerifyError::InvalidInput`] if `value == 0`.
    pub const fn new(value: u64) -> Result<Self, VerifyError> {
        if value == 0 {
            return Err(VerifyError::InvalidInput);
        }
        Ok(Self(value))
    }

    /// Return the underlying `u64` build counter.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Validated normalized relative POSIX target path (`<channel>/<repo>/<version-or-ref>/<artifact>`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TargetPath(String);

impl TargetPath {
    /// Validate a target path against strict POSIX normalization, safe character set
    /// `[A-Za-z0-9._+-]`, expected channel prefix, and expected repo segment.
    ///
    /// # Errors
    /// - [`VerifyError::InvalidTargetPath`] for malformed syntax, traversal, unsafe chars, or wrong depth.
    /// - [`VerifyError::ChannelMismatch`] if the leading channel segment does not match `expected_channel`.
    /// - [`VerifyError::TargetMetadataMismatch`] if the repo segment does not match `expected_repo`.
    pub fn parse_for_client(
        raw: &str,
        expected_channel: Channel,
        expected_repo: &str,
    ) -> Result<Self, VerifyError> {
        if raw.is_empty() || raw.len() > MAX_TARGET_PATH_BYTES {
            return Err(VerifyError::InvalidTargetPath);
        }

        let mut segments = raw.split('/');
        let mut count: usize = 0;
        let mut first_seg = "";
        let mut second_seg = "";

        for seg in &mut segments {
            if seg.is_empty() || seg == "." || seg == ".." {
                return Err(VerifyError::InvalidTargetPath);
            }
            if !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
            {
                return Err(VerifyError::InvalidTargetPath);
            }
            if count == 0 {
                first_seg = seg;
            } else if count == 1 {
                second_seg = seg;
            }
            count = count.saturating_add(1);
        }

        if count != 4 {
            return Err(VerifyError::InvalidTargetPath);
        }
        if first_seg != expected_channel.as_str() {
            return Err(VerifyError::ChannelMismatch);
        }
        if second_seg != expected_repo {
            return Err(VerifyError::TargetMetadataMismatch);
        }

        Ok(Self(raw.to_owned()))
    }

    /// Return the validated target path string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Persisted per-channel atomic TUF client state (`{genesis_sha256, root, timestamp?, snapshot?, targets?}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelState {
    /// Compiled-in `SHA-256` digest of the channel's genesis `1.root.json`.
    pub genesis_sha256: Sha256Hex,
    /// Raw UTF-8 JSON bytes of the latest trusted `root(N).json`.
    pub root_json: String,
    /// Raw UTF-8 JSON bytes of the latest trusted `timestamp.json`, if any.
    pub timestamp_json: Option<String>,
    /// Raw UTF-8 JSON bytes of the latest trusted `snapshot.json`, if any.
    pub snapshot_json: Option<String>,
    /// Raw UTF-8 JSON bytes of the latest trusted `targets.json`, if any.
    pub targets_json: Option<String>,
}

/// Client expectations for target selection and anti-downgrade verification (Step 6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetExpectation {
    /// Expected normalized relative target path inside `targets.json`.
    pub target_path: String,
    /// Expected repository identifier (`custom.repo`).
    pub repo: String,
    /// Expected target platform identifier (`custom.platform`).
    pub platform: String,
    /// Expected artifact kind (`custom.artifact_kind`).
    pub artifact_kind: String,
    /// Currently installed strict `SemVer` string.
    pub installed_version: String,
    /// Currently installed globally monotonic build counter (`>= 1`).
    pub installed_monotonic_build: MonotonicBuild,
    /// `false` for normal updates (requires strictly newer `>`), `true` for offline re-verification (`>=`).
    pub allow_same_version: bool,
    /// Expected Android package ID when verifying Android APKs.
    pub android_package_id: Option<String>,
    /// Currently installed Android `LongVersionCode` (`>= 1`) when verifying Android APKs.
    pub installed_android_version_code: Option<u64>,
}

/// Full input bundle for deterministic TUF v1.0.37 dual-family PQ metadata verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyMetadataInput {
    /// Caller-supplied UTC wall-clock time (the pure verifier never reads the system clock).
    pub now_utc: UnixSeconds,
    /// Expected isolated release channel (`stable` or `preview`).
    pub channel: Channel,
    /// Compiled-in `SHA-256` digest of the channel's genesis `1.root.json`.
    pub embedded_genesis_sha256: Sha256Hex,
    /// Compiled-in newest verified `root(N).json` on this genesis chain.
    pub embedded_root_json: String,
    /// Optional previously persisted per-channel TUF state from local disk.
    pub cached_state: Option<ChannelState>,
    /// Sequential newly fetched `root` metadata JSON strings (`K+1 .. N`).
    pub fetched_root_updates: Vec<String>,
    /// Newly fetched `timestamp.json` raw UTF-8 JSON string.
    pub fetched_timestamp_json: String,
    /// Newly fetched `<S>.snapshot.json` raw UTF-8 JSON string, or `None` to reuse cached snapshot.
    pub fetched_snapshot_json: Option<String>,
    /// Newly fetched `<T>.targets.json` raw UTF-8 JSON string, or `None` to reuse cached targets.
    pub fetched_targets_json: Option<String>,
    /// Target selection and anti-downgrade expectations.
    pub expected_target: TargetExpectation,
}

/// Verified target metadata returned once Steps 1–6 pass cleanly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTarget {
    /// Validated relative POSIX target path.
    pub target_path: String,
    /// Verified artifact byte length.
    pub length: u64,
    /// Verified artifact SHA-256 digest.
    pub sha256: Sha256Hex,
    /// Verified release channel.
    pub channel: Channel,
    /// Verified repository identifier.
    pub repo: String,
    /// Verified platform identifier.
    pub platform: String,
    /// Verified artifact kind.
    pub artifact_kind: String,
    /// Verified strict `SemVer` version string.
    pub version: String,
    /// Verified globally monotonic build counter.
    pub monotonic_build: MonotonicBuild,
    /// Optional minimum updater version required by the release.
    pub min_updater_version: Option<String>,
    /// Optional Android package ID.
    pub android_package_id: Option<String>,
    /// Optional Android version code.
    pub android_version_code: Option<u64>,
}

/// Verification decision produced by Step 6 after Steps 1–5 succeed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyStatus {
    /// Target is cryptographically verified and eligible for automatic download/install.
    Verified(VerifiedTarget),
    /// Metadata is verified and matches the currently installed release (`allow_same_version == false`):
    /// caller MUST still atomically persist `next_state` and MUST NOT re-download or reinstall.
    UpToDate {
        /// Verified target `SemVer` version matching the installed release.
        version: String,
        /// Verified target monotonic build counter matching the installed release.
        monotonic_build: MonotonicBuild,
    },
    /// Metadata is verified, but `installed_version < custom.min_updater_version`:
    /// caller MUST atomically persist `next_state`, refuse automatic installation, and direct the
    /// user to a manual update.
    ManualUpdateRequired {
        /// Minimum updater `SemVer` required by `custom.min_updater_version`.
        min_updater_version: String,
        /// Target release `SemVer` from `custom.version`.
        target_version: String,
    },
}

/// Verified output bundle containing both the verification decision and the new atomic channel state.
///
/// Per `rules/release-signing.md` Section 4.2 Step 5, callers MUST atomically persist `next_state`
/// strictly BEFORE downloading, verifying, installing, or launching any binary artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyMetadataOutput {
    /// Step 6 verification outcome (`Verified`, `UpToDate`, or `ManualUpdateRequired`).
    pub status: VerifyStatus,
    /// New verified atomic per-channel TUF state to persist before touching any binary.
    pub next_state: ChannelState,
    /// Final verified `root.json` version number (`N`).
    pub root_version: TufVersion,
    /// Active verified `timestamp.json` version number.
    pub timestamp_version: TufVersion,
    /// Active verified `snapshot.json` version number (`S`).
    pub snapshot_version: TufVersion,
    /// Active verified `targets.json` version number (`T`).
    pub targets_version: TufVersion,
}

/// Verification failure returned by [`crate::verify_metadata`], preserving the latest verified
/// per-channel TUF state from the last completed persist point (TUF v1.0.37 §4.2).
///
/// If `next_state` is `Some(state)`, callers MUST atomically persist `state` to local disk BEFORE
/// surfacing `error` so verified root revocations and anti-rollback metadata floors are never lost.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyMetadataError {
    /// Static verification error code explaining why verification stopped.
    pub error: VerifyError,
    /// Latest verified atomic per-channel TUF state to persist, or `None` if no state transition
    /// completed before the error occurred.
    pub next_state: Option<Box<ChannelState>>,
}

impl fmt::Display for VerifyMetadataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.error.as_str())
    }
}

impl std::error::Error for VerifyMetadataError {}

/// Input for verifying a complete Root rotation chain (`1.root.json -> ... -> N.root.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyRootChainInput {
    /// Caller-supplied UTC wall-clock time for final `root(N)` expiry verification.
    pub now_utc: UnixSeconds,
    /// Expected `SHA-256` digest of `genesis_root_json` (`1.root.json`).
    pub expected_genesis_sha256: Sha256Hex,
    /// Raw UTF-8 JSON bytes of `1.root.json`.
    pub genesis_root_json: String,
    /// Sequential updates `2.root.json .. N.root.json`.
    pub root_updates: Vec<String>,
}

/// Output of verifying a complete Root rotation chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRootChain {
    /// Verified `SHA-256` digest of `1.root.json`.
    pub genesis_sha256: Sha256Hex,
    /// Final verified Root version `N`.
    pub final_version: TufVersion,
    /// Final verified Root expiry timestamp (UTC Unix seconds).
    pub final_expires_utc: UnixSeconds,
}

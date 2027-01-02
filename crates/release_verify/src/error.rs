use std::fmt;

/// Errors returned by the TUF v1.0.37 dual-family post-quantum release verifier.
///
/// Every error code and `Display` message is strictly static and never reflects
/// untrusted metadata, target paths, keys, signatures, or digests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VerifyError {
    /// Metadata payload exceeded its role-specific maximum byte limit.
    OversizedMetadata,
    /// Metadata bytes were not valid UTF-8.
    InvalidUtf8,
    /// Metadata bytes started with a forbidden UTF-8 BOM.
    BomNotAllowed,
    /// Metadata bytes were not valid JSON or had trailing tokens.
    MalformedJson,
    /// JSON object contained duplicate keys at any nesting depth.
    DuplicateJsonKey,
    /// JSON payload contained a floating-point number.
    FloatNotAllowed,
    /// Metadata top-level envelope or signed object had missing, wrong-typed, or unknown fields.
    InvalidMetadataEnvelope,
    /// Metadata `spec_version` was malformed or its major version was not `1`.
    UnsupportedSpecVersion,
    /// Metadata `_type` did not match the expected TUF role.
    MetadataTypeMismatch,
    /// Metadata `expires` timestamp was not strict UTC RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
    InvalidTimestampFormat,
    /// Metadata `version` was zero or invalid.
    InvalidVersionNumber,
    /// Root metadata did not declare `consistent_snapshot: true`.
    ConsistentSnapshotRequired,
    /// Key ID was not 64 lowercase ASCII hex characters, was duplicated in a role key list, or aliased a duplicate public key in a role.
    InvalidKeyId,
    /// Key map key did not match `sha256(olpc_canonical_json(key_obj))`.
    KeyIdMismatch,
    /// Public key PEM, DER SPKI, OID, absent-parameters rule, or raw key length was invalid.
    InvalidPublicKey,
    /// Key used a disallowed legacy scheme, invalid version suffix, or mismatched `keytype`/`scheme`.
    UnsupportedKeyScheme,
    /// Metadata `signatures` array contained duplicate `keyid` entries.
    DuplicateSignatureKeyId,
    /// Signature hex encoding or length was invalid.
    InvalidSignatureFormat,
    /// Role threshold was `< 2` or fewer than `threshold` valid authorized signatures verified.
    InsufficientRoleThreshold,
    /// Verified signatures did not cover both required PQ families (`Lattice` and `HashBased`).
    DualFamilyRequired,
    /// Root update chain exceeded `MAX_ROOT_ROTATIONS`.
    TooManyRootRotations,
    /// Root update version did not increment sequentially (`i == prev + 1`) or genesis was not v1.
    RootVersionGap,
    /// Final trusted `root(N)` has expired (`expires <= now_utc`).
    RootExpired,
    /// Fetched `timestamp.json` rolled back below cached `timestamp.version`.
    TimestampRollback,
    /// Active `timestamp.json` has expired (`expires <= now_utc`).
    TimestampExpired,
    /// Snapshot version rolled back below cached timestamp/snapshot version or did not match expected version.
    SnapshotRollback,
    /// Active `snapshot.json` has expired (`expires <= now_utc`).
    SnapshotExpired,
    /// Required `snapshot.json` metadata bytes were missing when cached snapshot could not be reused.
    SnapshotMetaMissing,
    /// Fetched `snapshot.json` byte length did not match `timestamp.meta["snapshot.json"].length`.
    SnapshotLengthMismatch,
    /// Fetched `snapshot.json` SHA-256 did not match `timestamp.meta["snapshot.json"].hashes.sha256`.
    SnapshotDigestMismatch,
    /// Targets version rolled back below cached snapshot's targets floor or did not match expected version.
    TargetsRollback,
    /// Active `targets.json` has expired (`expires <= now_utc`).
    TargetsExpired,
    /// Required `targets.json` metadata bytes were missing when cached targets could not be reused.
    TargetsMetaMissing,
    /// Fetched `targets.json` byte length did not match `snapshot.meta["targets.json"].length`.
    TargetsLengthMismatch,
    /// Fetched `targets.json` SHA-256 did not match `snapshot.meta["targets.json"].hashes.sha256`.
    TargetsDigestMismatch,
    /// Policy v1 `targets.json` contained a forbidden `delegations` block.
    DelegationsNotAllowed,
    /// Target path failed strict normalized relative POSIX path validation.
    InvalidTargetPath,
    /// Requested target path was not present in verified `targets.json`.
    TargetNotFound,
    /// Target path prefix or `custom.channel` did not match the expected release channel.
    ChannelMismatch,
    /// Target `custom` metadata did not match expected repo, platform, artifact kind, or Android package ID.
    TargetMetadataMismatch,
    /// Version string (`custom.version`, `custom.min_updater_version`, or `installed_version`) was not valid `SemVer` 2.0.0.
    InvalidSemver,
    /// Target version, monotonic build, or Android version code was strictly older than installed.
    VersionDowngrade,
    /// Target `custom.monotonic_build` and `custom.version` (or Android version code) disagreed in ordering.
    VersionInconsistency,
    /// SHA-256 digest string was not 64 lowercase ASCII hex characters.
    InvalidDigest,
    /// Streamed or provided artifact byte length did not match verified `target.length`.
    ArtifactLengthMismatch,
    /// Streamed or provided artifact SHA-256 did not match verified `target.hashes.sha256`.
    ArtifactDigestMismatch,
    /// Caller-supplied verification input parameters were invalid (e.g., genesis mismatch or invalid installed build).
    InvalidInput,
}

impl VerifyError {
    /// Return the canonical `snake_case` machine identifier for this verification error.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OversizedMetadata => "oversized_metadata",
            Self::InvalidUtf8 => "invalid_utf8",
            Self::BomNotAllowed => "bom_not_allowed",
            Self::MalformedJson => "malformed_json",
            Self::DuplicateJsonKey => "duplicate_json_key",
            Self::FloatNotAllowed => "float_not_allowed",
            Self::InvalidMetadataEnvelope => "invalid_metadata_envelope",
            Self::UnsupportedSpecVersion => "unsupported_spec_version",
            Self::MetadataTypeMismatch => "metadata_type_mismatch",
            Self::InvalidTimestampFormat => "invalid_timestamp_format",
            Self::InvalidVersionNumber => "invalid_version_number",
            Self::ConsistentSnapshotRequired => "consistent_snapshot_required",
            Self::InvalidKeyId => "invalid_key_id",
            Self::KeyIdMismatch => "key_id_mismatch",
            Self::InvalidPublicKey => "invalid_public_key",
            Self::UnsupportedKeyScheme => "unsupported_key_scheme",
            Self::DuplicateSignatureKeyId => "duplicate_signature_key_id",
            Self::InvalidSignatureFormat => "invalid_signature_format",
            Self::InsufficientRoleThreshold => "insufficient_role_threshold",
            Self::DualFamilyRequired => "dual_family_required",
            Self::TooManyRootRotations => "too_many_root_rotations",
            Self::RootVersionGap => "root_version_gap",
            Self::RootExpired => "root_expired",
            Self::TimestampRollback => "timestamp_rollback",
            Self::TimestampExpired => "timestamp_expired",
            Self::SnapshotRollback => "snapshot_rollback",
            Self::SnapshotExpired => "snapshot_expired",
            Self::SnapshotMetaMissing => "snapshot_meta_missing",
            Self::SnapshotLengthMismatch => "snapshot_length_mismatch",
            Self::SnapshotDigestMismatch => "snapshot_digest_mismatch",
            Self::TargetsRollback => "targets_rollback",
            Self::TargetsExpired => "targets_expired",
            Self::TargetsMetaMissing => "targets_meta_missing",
            Self::TargetsLengthMismatch => "targets_length_mismatch",
            Self::TargetsDigestMismatch => "targets_digest_mismatch",
            Self::DelegationsNotAllowed => "delegations_not_allowed",
            Self::InvalidTargetPath => "invalid_target_path",
            Self::TargetNotFound => "target_not_found",
            Self::ChannelMismatch => "channel_mismatch",
            Self::TargetMetadataMismatch => "target_metadata_mismatch",
            Self::InvalidSemver => "invalid_semver",
            Self::VersionDowngrade => "version_downgrade",
            Self::VersionInconsistency => "version_inconsistency",
            Self::InvalidDigest => "invalid_digest",
            Self::ArtifactLengthMismatch => "artifact_length_mismatch",
            Self::ArtifactDigestMismatch => "artifact_digest_mismatch",
            Self::InvalidInput => "invalid_input",
        }
    }
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for VerifyError {}

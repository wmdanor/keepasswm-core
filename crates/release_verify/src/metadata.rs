use std::collections::{BTreeMap, BTreeSet};

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::canonical_json::{CanonValue, parse_strict_json, to_olpc_canonical_json};
use crate::crypto::{VerifiedKey, parse_verified_key};
use crate::error::VerifyError;
use crate::types::{
    Channel, KeyId, MAX_ROOT_BYTES, MAX_SNAPSHOT_BYTES, MAX_TARGETS_BYTES, MAX_TIMESTAMP_BYTES,
    MonotonicBuild, Sha256Hex, TufVersion, UnixSeconds,
};

/// Parsed signature entry from a TUF metadata envelope's `signatures` array.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureEntry {
    /// Signer key identifier (`64` lowercase hex chars).
    pub keyid: KeyId,
    /// Raw lowercase ASCII hex signature string.
    pub sig: String,
}

/// Authorized key set and signing threshold for a TUF role in `root.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleSpec {
    /// Deduplicated set of authorized key IDs for this role.
    pub keyids: BTreeSet<KeyId>,
    /// Minimum required valid signatures (Policy v1 enforces `>= 2`).
    pub threshold: u64,
}

/// Parsed TUF `root.json` metadata.
#[derive(Debug, Clone)]
pub struct ParsedRoot {
    /// OLPC Canonical JSON bytes of the `"signed"` object.
    pub canonical_signed: Vec<u8>,
    /// Envelope signatures.
    pub signatures: Vec<SignatureEntry>,
    /// Positive metadata version (`>= 1`).
    pub version: TufVersion,
    /// Expiry timestamp in UTC Unix seconds.
    pub expires: UnixSeconds,
    /// Verified public keys indexed by their verified `KeyId`.
    pub keys: BTreeMap<KeyId, VerifiedKey>,
    /// Root role delegation.
    pub root_role: RoleSpec,
    /// Timestamp role delegation.
    pub timestamp_role: RoleSpec,
    /// Snapshot role delegation.
    pub snapshot_role: RoleSpec,
    /// Targets role delegation.
    pub targets_role: RoleSpec,
}

/// Strict file hash/length/version descriptor used in `timestamp.meta` and `snapshot.meta`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetaFileSpec {
    /// Positive metadata version (`>= 1`).
    pub version: TufVersion,
    /// Exact expected byte length.
    pub length: u64,
    /// Exact expected SHA-256 digest.
    pub sha256: Sha256Hex,
}

/// Parsed TUF `timestamp.json` metadata.
#[derive(Debug, Clone)]
pub struct ParsedTimestamp {
    /// OLPC Canonical JSON bytes of the `"signed"` object.
    pub canonical_signed: Vec<u8>,
    /// Envelope signatures.
    pub signatures: Vec<SignatureEntry>,
    /// Positive metadata version (`>= 1`).
    pub version: TufVersion,
    /// Expiry timestamp in UTC Unix seconds.
    pub expires: UnixSeconds,
    /// Required `meta["snapshot.json"]` specification.
    pub snapshot_meta: MetaFileSpec,
}

/// Parsed TUF `snapshot.json` metadata.
#[derive(Debug, Clone)]
pub struct ParsedSnapshot {
    /// OLPC Canonical JSON bytes of the `"signed"` object.
    pub canonical_signed: Vec<u8>,
    /// Envelope signatures.
    pub signatures: Vec<SignatureEntry>,
    /// Positive metadata version (`>= 1`).
    pub version: TufVersion,
    /// Expiry timestamp in UTC Unix seconds.
    pub expires: UnixSeconds,
    /// Required `meta["targets.json"]` specification.
    pub targets_meta: MetaFileSpec,
}

/// Parsed `custom` metadata block for a `KeePassWM` target entry (`rules/release-signing.md` §3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetCustom {
    /// Release channel (`stable` or `preview`).
    pub channel: Channel,
    /// Repository identifier.
    pub repo: String,
    /// Target platform identifier.
    pub platform: String,
    /// Artifact kind identifier.
    pub artifact_kind: String,
    /// Strict `SemVer` 2.0.0 version string.
    pub version: String,
    /// Globally monotonic build counter (`>= 1`).
    pub monotonic_build: MonotonicBuild,
    /// Optional minimum updater `SemVer` string.
    pub min_updater_version: Option<String>,
    /// Optional Android package ID.
    pub android_package_id: Option<String>,
    /// Optional Android version code (`>= 1`).
    pub android_version_code: Option<u64>,
}

/// Parsed target entry in `targets.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTargetEntry {
    /// Exact artifact byte length.
    pub length: u64,
    /// Exact artifact SHA-256 digest.
    pub sha256: Sha256Hex,
    /// Raw `custom` object preserved for strict validation on selected target.
    pub custom: Option<BTreeMap<String, CanonValue>>,
}

/// Parsed TUF `targets.json` metadata.
#[derive(Debug, Clone)]
pub struct ParsedTargets {
    /// OLPC Canonical JSON bytes of the `"signed"` object.
    pub canonical_signed: Vec<u8>,
    /// Envelope signatures.
    pub signatures: Vec<SignatureEntry>,
    /// Positive metadata version (`>= 1`).
    pub version: TufVersion,
    /// Expiry timestamp in UTC Unix seconds.
    pub expires: UnixSeconds,
    /// Target entries indexed by their exact target path key.
    pub targets: BTreeMap<String, ParsedTargetEntry>,
}

/// Parse strict TUF UTC RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SSZ`) using `time`.
///
/// # Errors
/// Returns [`VerifyError::InvalidTimestampFormat`] if the string is not strict UTC `YYYY-MM-DDTHH:MM:SSZ`.
pub fn parse_tuf_utc_timestamp(raw: &str) -> Result<UnixSeconds, VerifyError> {
    if raw.len() != 20 || raw.as_bytes().get(10) != Some(&b'T') || !raw.ends_with('Z') {
        return Err(VerifyError::InvalidTimestampFormat);
    }
    let dt =
        OffsetDateTime::parse(raw, &Rfc3339).map_err(|_| VerifyError::InvalidTimestampFormat)?;
    Ok(UnixSeconds::new(dt.unix_timestamp()))
}

struct EnvelopeParts {
    signed_map: BTreeMap<String, CanonValue>,
    canonical_signed: Vec<u8>,
    signatures: Vec<SignatureEntry>,
}

fn parse_envelope(bytes: &[u8], max_bytes: usize) -> Result<EnvelopeParts, VerifyError> {
    let root_val = parse_strict_json(bytes, max_bytes)?;
    let CanonValue::Object(mut outer) = root_val else {
        return Err(VerifyError::InvalidMetadataEnvelope);
    };
    if outer.len() != 2 {
        return Err(VerifyError::InvalidMetadataEnvelope);
    }

    let signed_val = outer
        .remove("signed")
        .ok_or(VerifyError::InvalidMetadataEnvelope)?;
    let sigs_val = outer
        .remove("signatures")
        .ok_or(VerifyError::InvalidMetadataEnvelope)?;

    if !matches!(signed_val, CanonValue::Object(_)) {
        return Err(VerifyError::InvalidMetadataEnvelope);
    }
    let canonical_signed = to_olpc_canonical_json(&signed_val)?;
    let CanonValue::Object(signed_map) = signed_val else {
        return Err(VerifyError::InvalidMetadataEnvelope);
    };

    let CanonValue::Array(raw_sigs) = sigs_val else {
        return Err(VerifyError::InvalidMetadataEnvelope);
    };

    let mut signatures = Vec::with_capacity(raw_sigs.len());
    for item in raw_sigs {
        let CanonValue::Object(mut sig_obj) = item else {
            return Err(VerifyError::InvalidMetadataEnvelope);
        };
        if sig_obj.len() != 2 {
            return Err(VerifyError::InvalidMetadataEnvelope);
        }
        let keyid_str = take_string(&mut sig_obj, "keyid")?;
        let sig_str = take_string(&mut sig_obj, "sig")?;
        let keyid = KeyId::parse(&keyid_str)?;
        if sig_str.is_empty() {
            return Err(VerifyError::InvalidSignatureFormat);
        }
        signatures.push(SignatureEntry {
            keyid,
            sig: sig_str,
        });
    }

    Ok(EnvelopeParts {
        signed_map,
        canonical_signed,
        signatures,
    })
}

fn parse_common_signed(
    signed: &BTreeMap<String, CanonValue>,
    expected_type: &str,
) -> Result<(TufVersion, UnixSeconds), VerifyError> {
    let meta_type = get_string(signed, "_type")?;
    if meta_type != expected_type {
        return Err(VerifyError::MetadataTypeMismatch);
    }

    let spec_version = get_string(signed, "spec_version")?;
    let parsed_spec =
        semver::Version::parse(spec_version).map_err(|_| VerifyError::UnsupportedSpecVersion)?;
    if parsed_spec.major != 1 || !parsed_spec.pre.is_empty() || !parsed_spec.build.is_empty() {
        return Err(VerifyError::UnsupportedSpecVersion);
    }

    let raw_version = get_u64(signed, "version")?;
    let version = TufVersion::new(raw_version)?;

    let expires_str = get_string(signed, "expires")?;
    let expires = parse_tuf_utc_timestamp(expires_str)?;

    Ok((version, expires))
}

/// Strictly parse and validate a `root.json` metadata document (without checking role signatures yet).
///
/// Enforces:
/// - `MAX_ROOT_BYTES`, strict JSON (no BOM, no dup keys, no floats), exact envelope keys
/// - `_type == "root"`, `spec_version` major `1`, positive `version`, strict UTC `expires`
/// - `consistent_snapshot == true`
/// - Every `keys` entry has `keyid == sha256(olpc_canonical_json(key_obj))` (constant-time)
/// - Every known key parses cleanly via strict RFC 7468 PEM / RFC 9881 / RFC 9909 SPKI
/// - Exact 4 roles (`root`, `timestamp`, `snapshot`, `targets`), each with unique `keyids` and `threshold >= 2`.
///
/// # Errors
/// Returns [`VerifyError`] on any structural, key-ID, SPKI, or schema violation.
pub fn parse_root_metadata(raw_json: &str) -> Result<ParsedRoot, VerifyError> {
    let parts = parse_envelope(raw_json.as_bytes(), MAX_ROOT_BYTES)?;
    let (version, expires) = parse_common_signed(&parts.signed_map, "root")?;

    let consistent_snapshot = get_bool(&parts.signed_map, "consistent_snapshot")?;
    if !consistent_snapshot {
        return Err(VerifyError::ConsistentSnapshotRequired);
    }

    let keys_map = get_object(&parts.signed_map, "keys")?;
    let mut verified_keys = BTreeMap::new();
    for (keyid_str, key_val) in keys_map {
        let declared_keyid = KeyId::parse(keyid_str)?;
        let key_obj = match key_val {
            CanonValue::Object(map) => map,
            CanonValue::Null
            | CanonValue::Bool(_)
            | CanonValue::Int(_)
            | CanonValue::Uint(_)
            | CanonValue::String(_)
            | CanonValue::Array(_) => return Err(VerifyError::InvalidMetadataEnvelope),
        };

        let canonical_key = to_olpc_canonical_json(key_val)?;
        let computed_digest = Sha256Hex::digest_bytes(&canonical_key);
        if !declared_keyid.as_sha256().ct_eq(&computed_digest) {
            return Err(VerifyError::KeyIdMismatch);
        }

        let keytype = get_string(key_obj, "keytype")?;
        let scheme = get_string(key_obj, "scheme")?;
        let keyval = get_object(key_obj, "keyval")?;
        let public_pem = get_string(keyval, "public")?;

        let verified_key = parse_verified_key(keytype, scheme, public_pem)?;
        verified_keys.insert(declared_keyid, verified_key);
    }

    let roles_map = get_object(&parts.signed_map, "roles")?;
    if roles_map.len() != 4 {
        return Err(VerifyError::InvalidMetadataEnvelope);
    }
    let root_role = parse_role_spec(get_object(roles_map, "root")?)?;
    let timestamp_role = parse_role_spec(get_object(roles_map, "timestamp")?)?;
    let snapshot_role = parse_role_spec(get_object(roles_map, "snapshot")?)?;
    let targets_role = parse_role_spec(get_object(roles_map, "targets")?)?;

    Ok(ParsedRoot {
        canonical_signed: parts.canonical_signed,
        signatures: parts.signatures,
        version,
        expires,
        keys: verified_keys,
        root_role,
        timestamp_role,
        snapshot_role,
        targets_role,
    })
}

fn parse_role_spec(role_obj: &BTreeMap<String, CanonValue>) -> Result<RoleSpec, VerifyError> {
    if role_obj.len() != 2 {
        return Err(VerifyError::InvalidMetadataEnvelope);
    }
    let threshold = get_u64(role_obj, "threshold")?;
    if threshold < 2 {
        return Err(VerifyError::InsufficientRoleThreshold);
    }
    let keyids_arr = get_array(role_obj, "keyids")?;
    let mut keyids = BTreeSet::new();
    for item in keyids_arr {
        let CanonValue::String(s) = item else {
            return Err(VerifyError::InvalidMetadataEnvelope);
        };
        let kid = KeyId::parse(s)?;
        if !keyids.insert(kid) {
            return Err(VerifyError::InvalidKeyId);
        }
    }
    Ok(RoleSpec { keyids, threshold })
}

/// Strictly parse `timestamp.json` metadata (without verifying signatures yet).
///
/// # Errors
/// Returns [`VerifyError`] on any structural or schema violation.
pub fn parse_timestamp_metadata(raw_json: &str) -> Result<ParsedTimestamp, VerifyError> {
    let parts = parse_envelope(raw_json.as_bytes(), MAX_TIMESTAMP_BYTES)?;
    let (version, expires) = parse_common_signed(&parts.signed_map, "timestamp")?;

    let meta_map = get_object(&parts.signed_map, "meta")?;
    let snap_obj = meta_map
        .get("snapshot.json")
        .and_then(as_object)
        .ok_or(VerifyError::SnapshotMetaMissing)?;
    let snapshot_meta = parse_meta_file_spec(snap_obj)?;

    Ok(ParsedTimestamp {
        canonical_signed: parts.canonical_signed,
        signatures: parts.signatures,
        version,
        expires,
        snapshot_meta,
    })
}

/// Strictly parse `snapshot.json` metadata (without verifying signatures yet).
///
/// # Errors
/// Returns [`VerifyError`] on any structural or schema violation.
pub fn parse_snapshot_metadata(raw_json: &str) -> Result<ParsedSnapshot, VerifyError> {
    let parts = parse_envelope(raw_json.as_bytes(), MAX_SNAPSHOT_BYTES)?;
    let (version, expires) = parse_common_signed(&parts.signed_map, "snapshot")?;

    let meta_map = get_object(&parts.signed_map, "meta")?;
    let targets_obj = meta_map
        .get("targets.json")
        .and_then(as_object)
        .ok_or(VerifyError::TargetsMetaMissing)?;
    let targets_meta = parse_meta_file_spec(targets_obj)?;

    Ok(ParsedSnapshot {
        canonical_signed: parts.canonical_signed,
        signatures: parts.signatures,
        version,
        expires,
        targets_meta,
    })
}

fn parse_meta_file_spec(obj: &BTreeMap<String, CanonValue>) -> Result<MetaFileSpec, VerifyError> {
    let raw_version = get_u64(obj, "version")?;
    let version = TufVersion::new(raw_version)?;
    let length = get_u64(obj, "length")?;
    let hashes = get_object(obj, "hashes")?;
    let sha256_str = get_string(hashes, "sha256")?;
    let sha256 = Sha256Hex::parse(sha256_str)?;
    Ok(MetaFileSpec {
        version,
        length,
        sha256,
    })
}

/// Strictly parse `targets.json` metadata (without verifying signatures yet).
///
/// Rejects any `delegations` field under Policy v1 (`rules/release-signing.md` §§2.1, 4.2 Step 5).
///
/// # Errors
/// Returns [`VerifyError`] on any structural, delegations, or schema violation.
pub fn parse_targets_metadata(raw_json: &str) -> Result<ParsedTargets, VerifyError> {
    let parts = parse_envelope(raw_json.as_bytes(), MAX_TARGETS_BYTES)?;
    let (version, expires) = parse_common_signed(&parts.signed_map, "targets")?;

    if parts.signed_map.contains_key("delegations") {
        return Err(VerifyError::DelegationsNotAllowed);
    }

    let targets_map = get_object(&parts.signed_map, "targets")?;
    let mut targets = BTreeMap::new();
    for (path, val) in targets_map {
        let obj = as_object(val).ok_or(VerifyError::InvalidMetadataEnvelope)?;
        let length = get_u64(obj, "length")?;
        let hashes = get_object(obj, "hashes")?;
        let sha256 = Sha256Hex::parse(get_string(hashes, "sha256")?)?;
        let custom = match obj.get("custom") {
            Some(CanonValue::Object(map)) => Some(map.clone()),
            None => None,
            Some(
                CanonValue::Null
                | CanonValue::Bool(_)
                | CanonValue::Int(_)
                | CanonValue::Uint(_)
                | CanonValue::String(_)
                | CanonValue::Array(_),
            ) => return Err(VerifyError::InvalidMetadataEnvelope),
        };
        targets.insert(
            path.clone(),
            ParsedTargetEntry {
                length,
                sha256,
                custom,
            },
        );
    }

    Ok(ParsedTargets {
        canonical_signed: parts.canonical_signed,
        signatures: parts.signatures,
        version,
        expires,
        targets,
    })
}

/// Strictly parse the `custom` metadata block of a selected `KeePassWM` target (`rules/release-signing.md` §3.3).
///
/// # Errors
/// Returns [`VerifyError::InvalidMetadataEnvelope`], [`VerifyError::ChannelMismatch`], or [`VerifyError::InvalidInput`].
pub fn parse_target_custom(
    custom: Option<&BTreeMap<String, CanonValue>>,
) -> Result<TargetCustom, VerifyError> {
    let obj = custom.ok_or(VerifyError::InvalidMetadataEnvelope)?;

    // Reject unknown keys inside `custom`.
    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "channel"
                | "repo"
                | "platform"
                | "artifact_kind"
                | "version"
                | "monotonic_build"
                | "min_updater_version"
                | "android_package_id"
                | "android_version_code"
        ) {
            return Err(VerifyError::InvalidMetadataEnvelope);
        }
    }

    let channel = Channel::parse(get_string(obj, "channel")?)?;
    let repo = get_non_empty_string(obj, "repo")?;
    let platform = get_non_empty_string(obj, "platform")?;
    let artifact_kind = get_non_empty_string(obj, "artifact_kind")?;
    let version = get_non_empty_string(obj, "version")?;
    let raw_monotonic = get_u64(obj, "monotonic_build")?;
    let monotonic_build = MonotonicBuild::new(raw_monotonic)?;

    let min_updater_version = get_optional_non_empty_string(obj, "min_updater_version")?;
    let android_package_id = get_optional_non_empty_string(obj, "android_package_id")?;
    let android_version_code = get_optional_positive_u64(obj, "android_version_code")?;

    Ok(TargetCustom {
        channel,
        repo,
        platform,
        artifact_kind,
        version,
        monotonic_build,
        min_updater_version,
        android_package_id,
        android_version_code,
    })
}

fn as_object(val: &CanonValue) -> Option<&BTreeMap<String, CanonValue>> {
    match val {
        CanonValue::Object(map) => Some(map),
        CanonValue::Null
        | CanonValue::Bool(_)
        | CanonValue::Int(_)
        | CanonValue::Uint(_)
        | CanonValue::String(_)
        | CanonValue::Array(_) => None,
    }
}

fn get_object<'a>(
    map: &'a BTreeMap<String, CanonValue>,
    key: &str,
) -> Result<&'a BTreeMap<String, CanonValue>, VerifyError> {
    map.get(key)
        .and_then(as_object)
        .ok_or(VerifyError::InvalidMetadataEnvelope)
}

fn get_array<'a>(
    map: &'a BTreeMap<String, CanonValue>,
    key: &str,
) -> Result<&'a [CanonValue], VerifyError> {
    match map.get(key) {
        Some(CanonValue::Array(arr)) => Ok(arr.as_slice()),
        _ => Err(VerifyError::InvalidMetadataEnvelope),
    }
}

fn get_string<'a>(
    map: &'a BTreeMap<String, CanonValue>,
    key: &str,
) -> Result<&'a str, VerifyError> {
    match map.get(key) {
        Some(CanonValue::String(s)) => Ok(s.as_str()),
        _ => Err(VerifyError::InvalidMetadataEnvelope),
    }
}

fn take_string(map: &mut BTreeMap<String, CanonValue>, key: &str) -> Result<String, VerifyError> {
    match map.remove(key) {
        Some(CanonValue::String(s)) => Ok(s),
        _ => Err(VerifyError::InvalidMetadataEnvelope),
    }
}

fn get_non_empty_string(
    map: &BTreeMap<String, CanonValue>,
    key: &str,
) -> Result<String, VerifyError> {
    let value = get_string(map, key)?;
    if value.is_empty() {
        return Err(VerifyError::InvalidMetadataEnvelope);
    }
    Ok(value.to_owned())
}

fn get_optional_non_empty_string(
    map: &BTreeMap<String, CanonValue>,
    key: &str,
) -> Result<Option<String>, VerifyError> {
    match map.get(key) {
        None | Some(CanonValue::Null) => Ok(None),
        Some(CanonValue::String(s)) if !s.is_empty() => Ok(Some(s.clone())),
        _ => Err(VerifyError::InvalidMetadataEnvelope),
    }
}

fn get_optional_positive_u64(
    map: &BTreeMap<String, CanonValue>,
    key: &str,
) -> Result<Option<u64>, VerifyError> {
    match map.get(key) {
        None | Some(CanonValue::Null) => Ok(None),
        Some(CanonValue::Uint(v)) if *v >= 1 => Ok(Some(*v)),
        _ => Err(VerifyError::InvalidMetadataEnvelope),
    }
}

fn get_bool(map: &BTreeMap<String, CanonValue>, key: &str) -> Result<bool, VerifyError> {
    match map.get(key) {
        Some(CanonValue::Bool(b)) => Ok(*b),
        _ => Err(VerifyError::InvalidMetadataEnvelope),
    }
}

fn get_u64(map: &BTreeMap<String, CanonValue>, key: &str) -> Result<u64, VerifyError> {
    match map.get(key) {
        Some(CanonValue::Uint(v)) => Ok(*v),
        _ => Err(VerifyError::InvalidMetadataEnvelope),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_role_spec_enforces_threshold_at_least_two_and_accepts_three() {
        let kid1 = "11".repeat(32);
        let kid2 = "22".repeat(32);
        let kid3 = "33".repeat(32);

        let role_t1 = BTreeMap::from([
            (
                "keyids".to_owned(),
                CanonValue::Array(vec![CanonValue::String(kid1.clone())]),
            ),
            ("threshold".to_owned(), CanonValue::Uint(1)),
        ]);
        assert_eq!(
            parse_role_spec(&role_t1),
            Err(VerifyError::InsufficientRoleThreshold)
        );

        let role_t3 = BTreeMap::from([
            (
                "keyids".to_owned(),
                CanonValue::Array(vec![
                    CanonValue::String(kid1),
                    CanonValue::String(kid2),
                    CanonValue::String(kid3),
                ]),
            ),
            ("threshold".to_owned(), CanonValue::Uint(3)),
        ]);
        assert_eq!(parse_role_spec(&role_t3).unwrap().threshold, 3);
    }

    #[test]
    fn parse_target_custom_rejects_empty_optional_string_and_zero_android_version_code() {
        let mut custom = BTreeMap::from([
            (
                "channel".to_owned(),
                CanonValue::String("stable".to_owned()),
            ),
            ("repo".to_owned(), CanonValue::String("r".to_owned())),
            ("platform".to_owned(), CanonValue::String("p".to_owned())),
            (
                "artifact_kind".to_owned(),
                CanonValue::String("k".to_owned()),
            ),
            ("version".to_owned(), CanonValue::String("1.0.0".to_owned())),
            ("monotonic_build".to_owned(), CanonValue::Uint(1)),
            (
                "min_updater_version".to_owned(),
                CanonValue::String(String::new()),
            ),
        ]);
        assert_eq!(
            parse_target_custom(Some(&custom)),
            Err(VerifyError::InvalidMetadataEnvelope)
        );

        custom.insert("min_updater_version".to_owned(), CanonValue::Null);
        custom.insert("android_version_code".to_owned(), CanonValue::Uint(0));
        assert_eq!(
            parse_target_custom(Some(&custom)),
            Err(VerifyError::InvalidMetadataEnvelope)
        );
    }
}

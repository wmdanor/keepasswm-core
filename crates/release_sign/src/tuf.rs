use std::collections::{BTreeMap, BTreeSet};

use keepasswm_core_release_verify::{
    Channel, KeyId, MAX_ROOT_BYTES, MAX_SNAPSHOT_BYTES, MAX_TARGETS_BYTES, MAX_TIMESTAMP_BYTES,
    MonotonicBuild, Sha256Hex, TargetExpectation, TargetPath, TufVersion, UnixSeconds, VerifyError,
    VerifyMetadataInput, VerifyRootChainInput, canonicalize_json_bytes, parse_strict_json,
    parse_tuf_utc_timestamp, verify_metadata, verify_root_chain, verify_root_transition,
    verify_targets_against_root_ignoring_expiry, verify_targets_standalone,
};
use serde_json::{Map, Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::error::SignError;
use crate::keys::{LoadedPublicKey, LoadedSigningKey, SigningScheme};

/// TUF specification version emitted in all signed metadata.
pub const TUF_SPEC_VERSION: &str = "1.0.37";
/// Default Offline Root expiry horizon: 20 years (`rules/release-signing.md` §1.2).
pub const DEFAULT_ROOT_EXPIRES_DAYS: u32 = 7_305;
/// Default `targets.json` expiry horizon: 2 years (`rules/release-signing.md` §1.2).
pub const DEFAULT_TARGETS_EXPIRES_DAYS: u32 = 730;
/// Default `snapshot.json` and `timestamp.json` expiry horizon: 1 year (`rules/release-signing.md` §1.2).
pub const DEFAULT_FRESHNESS_EXPIRES_DAYS: u32 = 365;

/// Resolve caller-supplied UTC `--now` override or current system UTC time.
///
/// # Errors
/// Returns [`SignError::SelfVerifyFailed`] if `now_override` is not strict `YYYY-MM-DDTHH:MM:SSZ`.
pub fn resolve_now(now_override: Option<&str>) -> Result<UnixSeconds, SignError> {
    match now_override {
        Some(raw) => Ok(parse_tuf_utc_timestamp(raw)?),
        None => Ok(UnixSeconds::new(OffsetDateTime::now_utc().unix_timestamp())),
    }
}

/// Resolve an expiry UTC timestamp from `--expires` or `now_utc + expires_days * 86400`.
///
/// # Errors
/// Returns [`SignError::InvalidArgument`] or [`SignError::SelfVerifyFailed`] on invalid/past expiry.
pub fn resolve_expires(
    now_utc: UnixSeconds,
    expires_override: Option<&str>,
    expires_days: u32,
) -> Result<String, SignError> {
    if let Some(raw) = expires_override {
        if parse_tuf_utc_timestamp(raw)? <= now_utc {
            return Err(SignError::InvalidArgument("expires must be after now"));
        }
        return Ok(raw.to_owned());
    }
    if expires_days == 0 {
        return Err(SignError::InvalidArgument("expires-days must be >= 1"));
    }
    let exp_secs = i64::from(expires_days)
        .checked_mul(86_400)
        .and_then(|d| now_utc.get().checked_add(d))
        .ok_or(SignError::InvalidArgument("expires overflow"))?;
    let formatted = OffsetDateTime::from_unix_timestamp(exp_secs)
        .map_err(|_| SignError::InvalidArgument("expires out of range"))?
        .format(&Rfc3339)
        .map_err(|_| SignError::InvalidArgument("failed to format expires"))?;
    let _ = parse_tuf_utc_timestamp(&formatted)?;
    Ok(formatted)
}

/// Pair of Policy v1 public keys (1 `ML-DSA-87` + 1 `SLH-DSA-SHAKE-256s`) for one TUF role.
#[derive(Debug, Clone)]
pub struct RolePublicKeys {
    /// Family A (`Lattice`) `ML-DSA-87` public key.
    pub mldsa: LoadedPublicKey,
    /// Family B (`HashBased`) `SLH-DSA-SHAKE-256s` public key.
    pub slhdsa: LoadedPublicKey,
}

/// Structured target metadata fields for `sign-targets` (`rules/release-signing.md` §3.3).
#[derive(Debug, Clone)]
#[allow(
    missing_docs,
    reason = "Field names directly mirror TUF §3.3 custom schema"
)]
pub struct TargetSpec {
    pub channel: Channel,
    pub target_path: String,
    pub repo: String,
    pub platform: String,
    pub artifact_kind: String,
    pub app_version: String,
    pub monotonic_build: MonotonicBuild,
    pub min_updater_version: Option<String>,
    pub android_package_id: Option<String>,
    pub android_version_code: Option<u64>,
    pub artifact_length: u64,
    pub artifact_sha256: Sha256Hex,
}

/// Build, sign, and self-verify a TUF v1.0.37 dual-family PQ `root.json` (genesis or rotation).
///
/// # Errors
/// Fails closed if roles share keys, version continuity fails, or `release_verify` rejects the result.
pub fn build_and_sign_root(
    version: TufVersion,
    now_utc: UnixSeconds,
    expires: &str,
    prev_root_json: Option<&str>,
    role_pubs: &[(&'static str, RolePublicKeys); 4],
    signers: &[&LoadedSigningKey],
) -> Result<String, SignError> {
    if prev_root_json.is_none() && version.get() != 1 {
        return Err(SignError::InvalidArgument("genesis root must be v1"));
    }

    let (mut keys, mut roles, mut seen) = (Map::new(), Map::new(), BTreeSet::new());
    for (name, pair) in role_pubs {
        if pair.mldsa.scheme != SigningScheme::MlDsa87
            || pair.slhdsa.scheme != SigningScheme::SlhDsaShake256s
        {
            return Err(SignError::InvalidKeyFormat(
                "role requires ML-DSA-87 and SLH-DSA-SHAKE-256s keys",
            ));
        }
        for pk in [&pair.mldsa, &pair.slhdsa] {
            if !seen.insert(pk.keyid) {
                return Err(SignError::InvalidArgument("roles must use distinct keys"));
            }
            let kid = pk.keyid.as_sha256().to_hex_string();
            keys.insert(kid, json!({ "keytype": pk.scheme.keytype(), "keyval": { "public": pk.public_pem }, "scheme": pk.scheme.scheme() }));
        }
        let mut kids = vec![
            pair.mldsa.keyid.as_sha256().to_hex_string(),
            pair.slhdsa.keyid.as_sha256().to_hex_string(),
        ];
        kids.sort();
        roles.insert(
            (*name).to_owned(),
            json!({ "keyids": kids, "threshold": 2 }),
        );
    }

    let signed = json!({
        "_type": "root", "consistent_snapshot": true, "expires": expires,
        "keys": keys, "roles": roles, "spec_version": TUF_SPEC_VERSION, "version": version.get(),
    });
    let raw = sign_envelope(&signed, signers, false, MAX_ROOT_BYTES)?;
    match prev_root_json {
        None => {
            let _ = verify_root_chain(&VerifyRootChainInput {
                now_utc,
                expected_genesis_sha256: Sha256Hex::digest_bytes(raw.as_bytes()),
                genesis_root_json: raw.clone(),
                root_updates: Vec::new(),
            })?;
        }
        Some(prev) => {
            let _ = verify_root_transition(prev, &raw, now_utc)?;
        }
    }
    Ok(raw)
}

/// Build, dual-sign, and self-verify `targets.json` against `root_json`.
///
/// # Errors
/// Fails closed on invalid target path/channel/SemVer/Android fields or `verify_targets_standalone`.
pub fn build_and_sign_targets(
    root_json: &str,
    existing_targets_json: Option<&str>,
    version: TufVersion,
    now_utc: UnixSeconds,
    expires: &str,
    spec: &TargetSpec,
    signers: [&LoadedSigningKey; 2],
) -> Result<(String, usize), SignError> {
    let validated = TargetPath::parse_for_client(&spec.target_path, spec.channel, &spec.repo)?;
    if spec.platform.is_empty() || spec.artifact_kind.is_empty() {
        return Err(SignError::InvalidArgument(
            "platform and artifact_kind required",
        ));
    }
    let _ = semver::Version::parse(&spec.app_version)
        .map_err(|_| SignError::InvalidArgument("app-version must be SemVer"))?;
    if let Some(min_ver) = &spec.min_updater_version {
        let _ = semver::Version::parse(min_ver)
            .map_err(|_| SignError::InvalidArgument("min-updater-version must be SemVer"))?;
    }
    match (&spec.android_package_id, spec.android_version_code) {
        (Some(pkg), Some(code)) if !pkg.is_empty() && code >= 1 => {}
        (None, None) => {}
        _ => return Err(SignError::InvalidArgument("android fields must be paired")),
    }

    let mut targets = match existing_targets_json {
        Some(raw) => load_existing_targets(root_json, raw, spec.channel)?,
        None => Map::new(),
    };
    targets.insert(
        validated.as_str().to_owned(),
        json!({
            "custom": {
                "android_package_id": spec.android_package_id,
                "android_version_code": spec.android_version_code,
                "artifact_kind": spec.artifact_kind,
                "channel": spec.channel.as_str(),
                "min_updater_version": spec.min_updater_version,
                "monotonic_build": spec.monotonic_build.get(),
                "platform": spec.platform,
                "repo": spec.repo,
                "version": spec.app_version,
            },
            "hashes": { "sha256": spec.artifact_sha256.to_hex_string() },
            "length": spec.artifact_length,
        }),
    );
    let count = targets.len();
    let signed = json!({
        "_type": "targets", "expires": expires, "spec_version": TUF_SPEC_VERSION,
        "targets": targets, "version": version.get(),
    });
    let raw = sign_envelope(&signed, &signers, true, MAX_TARGETS_BYTES)?;
    let _ = verify_targets_standalone(root_json, &raw, now_utc)?;
    Ok((raw, count))
}

/// Build, dual-sign, and end-to-end self-verify `snapshot.json` + `timestamp.json`.
///
/// # Errors
/// Fails closed if `targets_json` is invalid or `verify_metadata` rejects the full TUF chain.
pub fn build_and_sign_freshness(
    root_json: &str,
    targets_json: &str,
    versions: (TufVersion, TufVersion),
    now_utc: UnixSeconds,
    expires: &str,
    snapshot_signers: [&LoadedSigningKey; 2],
    timestamp_signers: [&LoadedSigningKey; 2],
) -> Result<(String, String), SignError> {
    let (snap_ver, ts_ver) = versions;
    let _ = verify_targets_standalone(root_json, targets_json, now_utc)?;
    let (targets_ver, channel, expected_target) = extract_targets_summary(targets_json)?;
    let t_len = u64::try_from(targets_json.len()).map_err(|_| SignError::FileTooLarge)?;
    let t_sha = Sha256Hex::digest_bytes(targets_json.as_bytes()).to_hex_string();
    let snap_signed = json!({
        "_type": "snapshot", "expires": expires, "spec_version": TUF_SPEC_VERSION, "version": snap_ver.get(),
        "meta": { "targets.json": { "hashes": { "sha256": t_sha }, "length": t_len, "version": targets_ver.get() } },
    });
    let snap_json = sign_envelope(&snap_signed, &snapshot_signers, true, MAX_SNAPSHOT_BYTES)?;

    let s_len = u64::try_from(snap_json.len()).map_err(|_| SignError::FileTooLarge)?;
    let s_sha = Sha256Hex::digest_bytes(snap_json.as_bytes()).to_hex_string();
    let ts_signed = json!({
        "_type": "timestamp", "expires": expires, "spec_version": TUF_SPEC_VERSION, "version": ts_ver.get(),
        "meta": { "snapshot.json": { "hashes": { "sha256": s_sha }, "length": s_len, "version": snap_ver.get() } },
    });
    let ts_json = sign_envelope(&ts_signed, &timestamp_signers, true, MAX_TIMESTAMP_BYTES)?;

    let _ = verify_metadata(&VerifyMetadataInput {
        now_utc,
        channel,
        embedded_genesis_sha256: Sha256Hex::digest_bytes(root_json.as_bytes()),
        embedded_root_json: root_json.to_owned(),
        cached_state: None,
        fetched_root_updates: Vec::new(),
        fetched_timestamp_json: ts_json.clone(),
        fetched_snapshot_json: Some(snap_json.clone()),
        fetched_targets_json: Some(targets_json.to_owned()),
        expected_target,
    })
    .map_err(|err| SignError::SelfVerifyFailed(err.error))?;
    Ok((snap_json, ts_json))
}

fn sign_envelope(
    signed: &Value,
    signers: &[&LoadedSigningKey],
    reject_duplicates: bool,
    max_bytes: usize,
) -> Result<String, SignError> {
    let signed_bytes = serde_json::to_vec(signed)
        .map_err(|_| SignError::InvalidArgument("serialize signed failed"))?;
    let canon = canonicalize_json_bytes(&signed_bytes, max_bytes)?;
    let mut unique: BTreeMap<KeyId, &LoadedSigningKey> = BTreeMap::new();
    for signer in signers {
        if unique.insert(signer.keyid(), *signer).is_some() && reject_duplicates {
            return Err(SignError::InvalidArgument("duplicate signing key for role"));
        }
    }
    let mut sigs = Vec::with_capacity(unique.len());
    for (kid, signer) in unique {
        sigs.push(json!({ "keyid": kid.as_sha256().to_hex_string(), "sig": signer.sign_canonical_signed(&canon)? }));
    }
    serde_json::to_string(&json!({ "signatures": sigs, "signed": signed }))
        .map_err(|_| SignError::InvalidArgument("serialize envelope failed"))
}

fn parse_signed_targets_obj(raw: &str) -> Result<Map<String, Value>, SignError> {
    let _ = parse_strict_json(raw.as_bytes(), MAX_TARGETS_BYTES)?;
    let doc: Value =
        serde_json::from_str(raw).map_err(|_| SignError::InvalidArgument("bad JSON"))?;
    doc.get("signed")
        .and_then(Value::as_object)
        .cloned()
        .ok_or(SignError::InvalidArgument("missing signed object"))
}

fn load_existing_targets(
    root_json: &str,
    raw: &str,
    channel: Channel,
) -> Result<Map<String, Value>, SignError> {
    let (_, existing_channel) = verify_targets_against_root_ignoring_expiry(root_json, raw)?;
    if existing_channel != channel {
        return Err(SignError::SelfVerifyFailed(VerifyError::ChannelMismatch));
    }
    let signed = parse_signed_targets_obj(raw)?;
    signed
        .get("targets")
        .and_then(Value::as_object)
        .cloned()
        .ok_or(SignError::InvalidArgument("missing signed.targets"))
}

fn extract_targets_summary(
    raw: &str,
) -> Result<(TufVersion, Channel, TargetExpectation), SignError> {
    let signed = parse_signed_targets_obj(raw)?;
    let ver = TufVersion::new(
        signed
            .get("version")
            .and_then(Value::as_u64)
            .ok_or(SignError::InvalidArgument("missing signed.version"))?,
    )?;
    let targets = signed
        .get("targets")
        .and_then(Value::as_object)
        .ok_or(SignError::InvalidArgument("missing signed.targets"))?;
    let (path, entry) = targets
        .iter()
        .next()
        .ok_or(SignError::InvalidArgument("targets.json is empty"))?;
    let custom = entry
        .get("custom")
        .and_then(Value::as_object)
        .ok_or(SignError::InvalidArgument("target missing custom"))?;
    let req = |k: &str| {
        custom
            .get(k)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .ok_or(SignError::InvalidArgument("missing target custom field"))
    };
    let channel = Channel::parse(&req("channel")?)?;
    let build = MonotonicBuild::new(
        custom
            .get("monotonic_build")
            .and_then(Value::as_u64)
            .ok_or(SignError::InvalidArgument("missing monotonic_build"))?,
    )?;
    Ok((
        ver,
        channel,
        TargetExpectation {
            target_path: path.clone(),
            repo: req("repo")?,
            platform: req("platform")?,
            artifact_kind: req("artifact_kind")?,
            installed_version: req("version")?,
            installed_monotonic_build: build,
            allow_same_version: true,
            android_package_id: custom
                .get("android_package_id")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            installed_android_version_code: custom
                .get("android_version_code")
                .and_then(Value::as_u64),
        },
    ))
}

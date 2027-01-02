use std::cmp::Ordering;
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
    let new_semver = semver::Version::parse(&spec.app_version)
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

    let new_entry = json!({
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
    });
    let mut targets = match existing_targets_json {
        Some(raw) => {
            let (existing_version, existing) = load_existing_targets(root_json, raw, spec.channel)?;
            validate_existing_targets_merge(
                existing_version,
                version,
                &existing,
                validated.as_str(),
                &new_entry,
                spec,
                &new_semver,
            )?;
            existing
        }
        None => Map::new(),
    };
    targets.insert(validated.as_str().to_owned(), new_entry);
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
) -> Result<(TufVersion, Map<String, Value>), SignError> {
    let (existing_version, existing_channel) =
        verify_targets_against_root_ignoring_expiry(root_json, raw)?;
    if existing_channel != channel {
        return Err(SignError::SelfVerifyFailed(VerifyError::ChannelMismatch));
    }
    let signed = parse_signed_targets_obj(raw)?;
    let targets = signed
        .get("targets")
        .and_then(Value::as_object)
        .cloned()
        .ok_or(SignError::InvalidArgument("missing signed.targets"))?;
    Ok((existing_version, targets))
}

fn validate_existing_targets_merge(
    existing_version: TufVersion,
    new_version: TufVersion,
    existing_targets: &Map<String, Value>,
    target_path: &str,
    new_entry: &Value,
    spec: &TargetSpec,
    new_semver: &semver::Version,
) -> Result<(), SignError> {
    if new_version < existing_version {
        return Err(SignError::InvalidArgument(
            "targets version must not decrease below existing version",
        ));
    }
    if let Some(prev_entry) = existing_targets.get(target_path) {
        if prev_entry != new_entry {
            return Err(SignError::InvalidArgument(
                "cannot modify existing target entry",
            ));
        }
        return Ok(());
    }
    for entry in existing_targets.values() {
        let custom = entry
            .get("custom")
            .and_then(Value::as_object)
            .ok_or(SignError::InvalidArgument("existing target missing custom"))?;
        let same_base_line = custom.get("repo").and_then(Value::as_str) == Some(spec.repo.as_str())
            && custom.get("platform").and_then(Value::as_str) == Some(spec.platform.as_str())
            && custom.get("artifact_kind").and_then(Value::as_str)
                == Some(spec.artifact_kind.as_str());
        if !same_base_line {
            continue;
        }
        let ex_android_pkg = custom.get("android_package_id").and_then(Value::as_str);
        if ex_android_pkg.is_some() != spec.android_package_id.is_some() {
            return Err(SignError::InvalidArgument(
                "cannot mix android and non-android targets in the same product line",
            ));
        }
        if ex_android_pkg != spec.android_package_id.as_deref() {
            continue;
        }
        let ex_build = custom
            .get("monotonic_build")
            .and_then(Value::as_u64)
            .ok_or(SignError::InvalidArgument(
                "existing target missing monotonic_build",
            ))?;
        if spec.monotonic_build.get() <= ex_build {
            return Err(SignError::InvalidArgument(
                "monotonic_build must increase within product line",
            ));
        }
        let ex_ver =
            custom
                .get("version")
                .and_then(Value::as_str)
                .ok_or(SignError::InvalidArgument(
                    "existing target missing version",
                ))?;
        let ex_semver = semver::Version::parse(ex_ver)
            .map_err(|_| SignError::InvalidArgument("existing target version must be SemVer"))?;
        if new_semver.cmp_precedence(&ex_semver) != Ordering::Greater {
            return Err(SignError::InvalidArgument(
                "app-version must increase within product line",
            ));
        }
        if let Some(new_code) = spec.android_version_code {
            let ex_code = custom
                .get("android_version_code")
                .and_then(Value::as_u64)
                .ok_or(SignError::InvalidArgument(
                    "existing android target missing android_version_code",
                ))?;
            if new_code <= ex_code {
                return Err(SignError::InvalidArgument(
                    "android_version_code must increase within product line",
                ));
            }
        }
    }
    Ok(())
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

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "Unit tests for target merge monotonicity and immutability invariants"
)]
mod tests {
    use super::*;

    struct TestTarget<'a> {
        path: &'a str,
        repo: &'a str,
        platform: &'a str,
        kind: &'a str,
        ver: &'a str,
        build: u64,
        android: Option<(&'a str, u64)>,
        bytes: &'a [u8],
    }

    fn mk_spec(t: &TestTarget<'_>) -> (TargetSpec, Value, semver::Version) {
        let sha = Sha256Hex::digest_bytes(t.bytes);
        let len = u64::try_from(t.bytes.len()).unwrap();
        let spec = TargetSpec {
            channel: Channel::Stable,
            target_path: t.path.to_owned(),
            repo: t.repo.to_owned(),
            platform: t.platform.to_owned(),
            artifact_kind: t.kind.to_owned(),
            app_version: t.ver.to_owned(),
            monotonic_build: MonotonicBuild::new(t.build).unwrap(),
            min_updater_version: None,
            android_package_id: t.android.map(|(p, _)| p.to_owned()),
            android_version_code: t.android.map(|(_, c)| c),
            artifact_length: len,
            artifact_sha256: sha,
        };
        let entry = json!({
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
        });
        (spec, entry, semver::Version::parse(t.ver).unwrap())
    }

    fn desk_target<'a>(path: &'a str, ver: &'a str, build: u64, bytes: &'a [u8]) -> TestTarget<'a> {
        TestTarget {
            path,
            repo: "keepasswm-desktop",
            platform: "linux-x86_64",
            kind: "appimage",
            ver,
            build,
            android: None,
            bytes,
        }
    }

    #[test]
    fn existing_targets_merge_enforces_version_immutability_and_desktop_monotonicity() {
        let (v4, v5, v6) = (
            TufVersion::new(4).unwrap(),
            TufVersion::new(5).unwrap(),
            TufVersion::new(6).unwrap(),
        );
        let desk_p1 = "stable/keepasswm-desktop/2.0.0/app.AppImage";
        let (base_spec, base_entry, base_semver) =
            mk_spec(&desk_target(desk_p1, "2.0.0", 42, b"v1-bytes"));
        let existing = Map::from_iter([(desk_p1.to_owned(), base_entry.clone())]);

        assert!(matches!(
            validate_existing_targets_merge(
                v5,
                v4,
                &existing,
                desk_p1,
                &base_entry,
                &base_spec,
                &base_semver
            ),
            Err(SignError::InvalidArgument(_))
        ));
        for ver in [v5, v6] {
            assert!(
                validate_existing_targets_merge(
                    v5,
                    ver,
                    &existing,
                    desk_p1,
                    &base_entry,
                    &base_spec,
                    &base_semver
                )
                .is_ok()
            );
        }

        let (diff_spec, diff_entry, diff_semver) =
            mk_spec(&desk_target(desk_p1, "2.0.0", 42, b"tampered"));
        assert!(matches!(
            validate_existing_targets_merge(
                v5,
                v6,
                &existing,
                desk_p1,
                &diff_entry,
                &diff_spec,
                &diff_semver
            ),
            Err(SignError::InvalidArgument(_))
        ));

        let desk_p2 = "stable/keepasswm-desktop/3.0.0/app.AppImage";
        for (ver, build) in [
            ("3.0.0", 1),
            ("3.0.0", 41),
            ("3.0.0", 42),
            ("2.0.0+meta", 43),
            ("1.9.9", 43),
        ] {
            let (cand_spec, cand_entry, cand_semver) =
                mk_spec(&desk_target(desk_p2, ver, build, b"v2"));
            assert!(matches!(
                validate_existing_targets_merge(
                    v5,
                    v6,
                    &existing,
                    desk_p2,
                    &cand_entry,
                    &cand_spec,
                    &cand_semver
                ),
                Err(SignError::InvalidArgument(_))
            ));
        }

        let (next_spec, next_entry, next_semver) =
            mk_spec(&desk_target(desk_p2, "3.0.0", 43, b"v2"));
        assert!(
            validate_existing_targets_merge(
                v5,
                v6,
                &existing,
                desk_p2,
                &next_entry,
                &next_spec,
                &next_semver
            )
            .is_ok()
        );
    }

    fn check_merge(
        ex_v: TufVersion,
        new_v: TufVersion,
        existing: &Map<String, Value>,
        t: &TestTarget<'_>,
    ) -> Result<(), SignError> {
        let (spec, entry, semver) = mk_spec(t);
        validate_existing_targets_merge(ex_v, new_v, existing, t.path, &entry, &spec, &semver)
    }

    #[test]
    fn existing_targets_merge_distinguishes_product_lines_and_android_version_code() {
        let (v5, v6) = (TufVersion::new(5).unwrap(), TufVersion::new(6).unwrap());
        let desk_p1 = "stable/keepasswm-desktop/2.0.0/app.AppImage";
        let (_, base_entry, _) = mk_spec(&desk_target(desk_p1, "2.0.0", 42, b"v1-bytes"));
        let apk_net = "stable/keepasswm-android/1.17.0-wm.12/net.apk";
        let (_, net_entry, _) = mk_spec(&TestTarget {
            path: apk_net,
            repo: "keepasswm-android",
            platform: "android-arm64",
            kind: "apk",
            ver: "1.17.0-wm.12",
            build: 42,
            android: Some(("io.github.wmdanor.keepasswm", 117_012)),
            bytes: b"net",
        });
        let existing = Map::from_iter([
            (desk_p1.to_owned(), base_entry),
            (apk_net.to_owned(), net_entry),
        ]);

        for (path, repo, platform, kind, android) in [
            (
                "stable/keepasswm-server/2.0.0/srv.tar.zst",
                "keepasswm-server",
                "linux-x86_64",
                "appimage",
                None,
            ),
            (
                "stable/keepasswm-desktop/2.0.0/app-arm64.AppImage",
                "keepasswm-desktop",
                "linux-aarch64",
                "appimage",
                None,
            ),
            (
                "stable/keepasswm-desktop/2.0.0/app.deb",
                "keepasswm-desktop",
                "linux-x86_64",
                "deb",
                None,
            ),
            (
                "stable/keepasswm-android/1.17.0-wm.12/nonet.apk",
                "keepasswm-android",
                "android-arm64",
                "apk",
                Some(("io.github.wmdanor.keepasswm_nonet", 117_012)),
            ),
        ] {
            let t = TestTarget {
                path,
                repo,
                platform,
                kind,
                ver: "2.0.0",
                build: 42,
                android,
                bytes: b"other",
            };
            assert!(check_merge(v5, v5, &existing, &t).is_ok());
        }

        let apk_net_v2 = "stable/keepasswm-android/1.17.0-wm.13/net.apk";
        for bad_code in [117_011, 117_012] {
            let t = TestTarget {
                path: apk_net_v2,
                repo: "keepasswm-android",
                platform: "android-arm64",
                kind: "apk",
                ver: "1.17.0-wm.13",
                build: 43,
                android: Some(("io.github.wmdanor.keepasswm", bad_code)),
                bytes: b"net2",
            };
            assert!(matches!(
                check_merge(v5, v6, &existing, &t),
                Err(SignError::InvalidArgument(_))
            ));
        }

        let ok = TestTarget {
            path: apk_net_v2,
            repo: "keepasswm-android",
            platform: "android-arm64",
            kind: "apk",
            ver: "1.17.0-wm.13",
            build: 43,
            android: Some(("io.github.wmdanor.keepasswm", 117_013)),
            bytes: b"net2",
        };
        assert!(check_merge(v5, v6, &existing, &ok).is_ok());
    }

    #[test]
    fn existing_targets_merge_rejects_mixed_android_and_non_android_lines() {
        let (v5, v6) = (TufVersion::new(5).unwrap(), TufVersion::new(6).unwrap());
        let desk_p1 = "stable/keepasswm-desktop/2.0.0/app.AppImage";
        let (_, base_entry, _) = mk_spec(&desk_target(desk_p1, "2.0.0", 42, b"v1-bytes"));
        let apk_net = "stable/keepasswm-android/1.17.0-wm.12/net.apk";
        let (_, net_entry, _) = mk_spec(&TestTarget {
            path: apk_net,
            repo: "keepasswm-android",
            platform: "android-arm64",
            kind: "apk",
            ver: "1.17.0-wm.12",
            build: 42,
            android: Some(("io.github.wmdanor.keepasswm", 117_012)),
            bytes: b"net",
        });
        let existing = Map::from_iter([
            (desk_p1.to_owned(), base_entry),
            (apk_net.to_owned(), net_entry),
        ]);

        // L5: omitting Android fields on an existing Android product line must fail closed.
        let android_missing_fields = TestTarget {
            path: "stable/keepasswm-android/1.17.0-wm.13/net.apk",
            repo: "keepasswm-android",
            platform: "android-arm64",
            kind: "apk",
            ver: "1.17.0-wm.13",
            build: 43,
            android: None,
            bytes: b"net2",
        };
        assert!(matches!(
            check_merge(v5, v6, &existing, &android_missing_fields),
            Err(SignError::InvalidArgument(_))
        ));

        // L5: adding Android fields onto an existing non-Android product line must fail closed.
        let desktop_adding_android = TestTarget {
            path: "stable/keepasswm-desktop/3.0.0/app.AppImage",
            repo: "keepasswm-desktop",
            platform: "linux-x86_64",
            kind: "appimage",
            ver: "3.0.0",
            build: 43,
            android: Some(("io.github.wmdanor.keepasswm", 1)),
            bytes: b"v2",
        };
        assert!(matches!(
            check_merge(v5, v6, &existing, &desktop_adding_android),
            Err(SignError::InvalidArgument(_))
        ));
    }
}

use std::collections::BTreeMap;
use std::path::PathBuf;

use keepasswm_core_release_verify::{
    Channel, ChannelState, MAX_TARGETS_BYTES, MonotonicBuild, Sha256Hex, TargetExpectation,
    TargetPath, UnixSeconds, VerifyMetadataInput, VerifyRootChainInput, VerifyStatus,
    canonicalize_json_bytes, verify_artifact_digest, verify_metadata, verify_root_chain,
};
use serde::Deserialize;

fn cases_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../cases/release_verify")
}

// ============================================================================
// File 01: OLPC Canonical JSON & Strict Parser Shared Vectors
// ============================================================================

#[derive(Debug, Deserialize)]
struct OlpcCaseFile {
    rules: u32,
    kind: String,
    canonical_vectors: Vec<OlpcCanonicalVector>,
    strict_parse_rejections: Vec<StrictParseRejection>,
}

#[derive(Debug, Deserialize)]
struct OlpcCanonicalVector {
    id: String,
    input_json: String,
    expected_canonical_hex: String,
    expected_sha256: String,
    rfc8259_sha256_differs: bool,
}

#[derive(Debug, Deserialize)]
struct StrictParseRejection {
    id: String,
    raw_hex: String,
    max_bytes: usize,
    expected_error: String,
}

#[test]
fn shared_case_01_olpc_canonical_json_and_strict_parser() {
    let raw = std::fs::read_to_string(cases_dir().join("01_olpc_canonical_json.json")).unwrap();
    let file: OlpcCaseFile = serde_json::from_str(&raw).unwrap();
    assert_eq!(file.rules, 1);
    assert_eq!(file.kind, "olpc_canonical_json");

    for vec in &file.canonical_vectors {
        let canon = canonicalize_json_bytes(vec.input_json.as_bytes(), MAX_TARGETS_BYTES)
            .unwrap_or_else(|e| panic!("vector {} failed: {e}", vec.id));
        let canon_hex = base16ct::lower::encode_string(&canon);
        assert_eq!(
            canon_hex, vec.expected_canonical_hex,
            "canonical bytes mismatch for {}",
            vec.id
        );
        let digest = Sha256Hex::digest_bytes(&canon).to_hex_string();
        assert_eq!(
            digest, vec.expected_sha256,
            "sha256 mismatch for {}",
            vec.id
        );

        if vec.rfc8259_sha256_differs {
            let parsed: serde_json::Value = serde_json::from_str(&vec.input_json).unwrap();
            let rfc8259 = serde_json::to_vec(&parsed).unwrap();
            let rfc8259_sha = Sha256Hex::digest_bytes(&rfc8259).to_hex_string();
            assert_ne!(
                rfc8259_sha, vec.expected_sha256,
                "vector {} expected RFC 8259 escaping to differ from OLPC",
                vec.id
            );
        }
    }

    for rej in &file.strict_parse_rejections {
        let bytes = base16ct::lower::decode_vec(&rej.raw_hex).unwrap();
        let err = canonicalize_json_bytes(&bytes, rej.max_bytes)
            .expect_err(&format!("expected error for {}", rej.id));
        assert_eq!(err.as_str(), rej.expected_error, "case {}", rej.id);
    }
}

// ============================================================================
// File 02: Target Paths & Artifact Integrity Shared Vectors
// ============================================================================

#[derive(Debug, Deserialize)]
struct PathAndArtifactCaseFile {
    rules: u32,
    kind: String,
    target_path_vectors: Vec<TargetPathVector>,
    artifact_vectors: Vec<ArtifactVector>,
}

#[derive(Debug, Deserialize)]
struct TargetPathVector {
    id: String,
    path: String,
    channel: String,
    repo: String,
    expected_ok: bool,
    expected_error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ArtifactVector {
    id: String,
    expected_length: u64,
    expected_sha256: String,
    actual_length: u64,
    actual_sha256: String,
    expected_ok: bool,
    expected_error: Option<String>,
}

#[test]
fn shared_case_02_target_paths_and_artifacts() {
    let raw =
        std::fs::read_to_string(cases_dir().join("02_target_paths_and_artifacts.json")).unwrap();
    let file: PathAndArtifactCaseFile = serde_json::from_str(&raw).unwrap();
    assert_eq!(file.rules, 1);
    assert_eq!(file.kind, "target_paths_and_artifacts");

    for vec in &file.target_path_vectors {
        let channel = Channel::parse(&vec.channel).unwrap();
        let res = TargetPath::parse_for_client(&vec.path, channel, &vec.repo);
        if vec.expected_ok {
            assert_eq!(
                res.unwrap_or_else(|e| panic!("vector {} failed: {e}", vec.id))
                    .as_str(),
                vec.path
            );
        } else {
            let err = res.expect_err(&format!("expected error for {}", vec.id));
            assert_eq!(
                Some(err.as_str()),
                vec.expected_error.as_deref(),
                "vector {}",
                vec.id
            );
        }
    }

    for vec in &file.artifact_vectors {
        let exp_sha = Sha256Hex::parse(&vec.expected_sha256).unwrap();
        let act_sha = Sha256Hex::parse(&vec.actual_sha256).unwrap();
        let res =
            verify_artifact_digest(vec.expected_length, &exp_sha, vec.actual_length, &act_sha);
        if vec.expected_ok {
            assert_eq!(res, Ok(()), "vector {}", vec.id);
        } else {
            let err = res.expect_err(&format!("expected error for {}", vec.id));
            assert_eq!(
                Some(err.as_str()),
                vec.expected_error.as_deref(),
                "vector {}",
                vec.id
            );
        }
    }
}

// ============================================================================
// File 03: Full TUF v1.0.37 + Dual-Family PQ (ML-DSA-87 + SLH-DSA-SHAKE-256s)
// ============================================================================

#[derive(Debug, Deserialize)]
struct TufPqCaseFile {
    rules: u32,
    kind: String,
    fixtures: BTreeMap<String, String>,
    root_chain_vectors: Vec<RootChainVector>,
    metadata_vectors: Vec<MetadataVector>,
}

#[derive(Debug, Deserialize)]
struct RootChainVector {
    id: String,
    now_utc: i64,
    expected_genesis_sha256: String,
    genesis_fixture: String,
    update_fixtures: Vec<String>,
    expected_ok: bool,
    expected_final_version: Option<u64>,
    expected_error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CachedStateRef {
    genesis_sha256: String,
    root_fixture: String,
    timestamp_fixture: Option<String>,
    snapshot_fixture: Option<String>,
    targets_fixture: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TargetExpectationRef {
    target_path: String,
    repo: String,
    platform: String,
    artifact_kind: String,
    installed_version: String,
    installed_monotonic_build: u64,
    allow_same_version: bool,
    android_package_id: Option<String>,
    installed_android_version_code: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct MetadataVector {
    id: String,
    now_utc: i64,
    channel: String,
    embedded_genesis_sha256: String,
    embedded_root_fixture: String,
    cached_state: Option<CachedStateRef>,
    fetched_root_update_fixtures: Vec<String>,
    fetched_timestamp_fixture: String,
    fetched_snapshot_fixture: Option<String>,
    fetched_targets_fixture: Option<String>,
    expected_target: TargetExpectationRef,
    expected_outcome: String, // "verified" | "up_to_date" | "manual_update_required" | "error"
    expected_error: Option<String>,
    expected_root_version: Option<u64>,
    expected_timestamp_version: Option<u64>,
    expected_snapshot_version: Option<u64>,
    expected_targets_version: Option<u64>,
    expected_min_updater_version: Option<String>,
    expected_persisted_state: Option<CachedStateRef>,
}

fn fixture<'a>(map: &'a BTreeMap<String, String>, key: &str) -> &'a str {
    map.get(key).map_or("", String::as_str)
}

#[allow(
    clippy::unwrap_used,
    reason = "Test helper constructing expected ChannelState from validated shared vectors"
)]
fn build_expected_state(fixtures: &BTreeMap<String, String>, cs: &CachedStateRef) -> ChannelState {
    ChannelState {
        genesis_sha256: Sha256Hex::parse(&cs.genesis_sha256).unwrap(),
        root_json: fixture(fixtures, &cs.root_fixture).to_owned(),
        timestamp_json: cs
            .timestamp_fixture
            .as_ref()
            .map(|k| fixture(fixtures, k).to_owned()),
        snapshot_json: cs
            .snapshot_fixture
            .as_ref()
            .map(|k| fixture(fixtures, k).to_owned()),
        targets_json: cs
            .targets_fixture
            .as_ref()
            .map(|k| fixture(fixtures, k).to_owned()),
    }
}

#[test]
fn shared_case_03_root_chain_vectors() {
    let raw = std::fs::read_to_string(cases_dir().join("03_tuf_pq_vectors.json")).unwrap();
    let file: TufPqCaseFile = serde_json::from_str(&raw).unwrap();
    assert_eq!(file.rules, 1);
    assert_eq!(file.kind, "tuf_pq_vectors");
    assert!(
        file.root_chain_vectors.len() >= 7,
        "expected >= 7 root_chain_vectors"
    );

    for vec in &file.root_chain_vectors {
        let input = VerifyRootChainInput {
            now_utc: UnixSeconds::new(vec.now_utc),
            expected_genesis_sha256: Sha256Hex::parse(&vec.expected_genesis_sha256).unwrap(),
            genesis_root_json: fixture(&file.fixtures, &vec.genesis_fixture).to_owned(),
            root_updates: vec
                .update_fixtures
                .iter()
                .map(|k| fixture(&file.fixtures, k).to_owned())
                .collect(),
        };
        let res = verify_root_chain(&input);
        if vec.expected_ok {
            let out = res.unwrap_or_else(|e| panic!("root_chain {} failed: {e}", vec.id));
            assert_eq!(
                Some(out.final_version.get()),
                vec.expected_final_version,
                "root_chain {}",
                vec.id
            );
        } else {
            let err = res.expect_err(&format!("root_chain {} expected error", vec.id));
            assert_eq!(
                Some(err.as_str()),
                vec.expected_error.as_deref(),
                "root_chain {}",
                vec.id
            );
        }
    }
}

#[allow(
    clippy::unwrap_used,
    reason = "Test helper parsing validated committed shared test vectors"
)]
fn build_metadata_input(
    fixtures: &BTreeMap<String, String>,
    vec: &MetadataVector,
) -> VerifyMetadataInput {
    let cached_state = vec
        .cached_state
        .as_ref()
        .map(|cs| build_expected_state(fixtures, cs));

    VerifyMetadataInput {
        now_utc: UnixSeconds::new(vec.now_utc),
        channel: Channel::parse(&vec.channel).unwrap(),
        embedded_genesis_sha256: Sha256Hex::parse(&vec.embedded_genesis_sha256).unwrap(),
        embedded_root_json: fixture(fixtures, &vec.embedded_root_fixture).to_owned(),
        cached_state,
        fetched_root_updates: vec
            .fetched_root_update_fixtures
            .iter()
            .map(|k| fixture(fixtures, k).to_owned())
            .collect(),
        fetched_timestamp_json: fixture(fixtures, &vec.fetched_timestamp_fixture).to_owned(),
        fetched_snapshot_json: vec
            .fetched_snapshot_fixture
            .as_ref()
            .map(|k| fixture(fixtures, k).to_owned()),
        fetched_targets_json: vec
            .fetched_targets_fixture
            .as_ref()
            .map(|k| fixture(fixtures, k).to_owned()),
        expected_target: TargetExpectation {
            target_path: vec.expected_target.target_path.clone(),
            repo: vec.expected_target.repo.clone(),
            platform: vec.expected_target.platform.clone(),
            artifact_kind: vec.expected_target.artifact_kind.clone(),
            installed_version: vec.expected_target.installed_version.clone(),
            installed_monotonic_build: MonotonicBuild::new(
                vec.expected_target.installed_monotonic_build,
            )
            .unwrap(),
            allow_same_version: vec.expected_target.allow_same_version,
            android_package_id: vec.expected_target.android_package_id.clone(),
            installed_android_version_code: vec.expected_target.installed_android_version_code,
        },
    }
}

fn assert_ok_versions_and_state(
    fixtures: &BTreeMap<String, String>,
    vec: &MetadataVector,
    out: &keepasswm_core_release_verify::VerifyMetadataOutput,
) {
    assert_eq!(Some(out.root_version.get()), vec.expected_root_version);
    assert_eq!(
        Some(out.timestamp_version.get()),
        vec.expected_timestamp_version
    );
    assert_eq!(
        Some(out.snapshot_version.get()),
        vec.expected_snapshot_version
    );
    assert_eq!(
        Some(out.targets_version.get()),
        vec.expected_targets_version
    );
    assert!(out.next_state.timestamp_json.is_some());
    assert!(out.next_state.snapshot_json.is_some());
    assert!(out.next_state.targets_json.is_some());
    if let Some(exp_state) = &vec.expected_persisted_state {
        assert_eq!(
            out.next_state,
            build_expected_state(fixtures, exp_state),
            "vector {} next_state mismatch",
            vec.id
        );
    }
}

#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "Test assertion helper verifying shared TUF metadata vectors"
)]
fn assert_metadata_vector_outcome(
    fixtures: &BTreeMap<String, String>,
    vec: &MetadataVector,
    res: Result<
        keepasswm_core_release_verify::VerifyMetadataOutput,
        keepasswm_core_release_verify::VerifyMetadataError,
    >,
) {
    match vec.expected_outcome.as_str() {
        "verified" => {
            let out = res.unwrap_or_else(|e| panic!("vector {} failed: {e}", vec.id));
            assert!(
                matches!(out.status, VerifyStatus::Verified(_)),
                "vector {} expected Verified, got {:?}",
                vec.id,
                out.status
            );
            assert_ok_versions_and_state(fixtures, vec, &out);
        }
        "up_to_date" => {
            let out = res.unwrap_or_else(|e| panic!("vector {} failed: {e}", vec.id));
            match &out.status {
                VerifyStatus::UpToDate {
                    version,
                    monotonic_build,
                } => {
                    assert_eq!(version, &vec.expected_target.installed_version);
                    assert_eq!(
                        monotonic_build.get(),
                        vec.expected_target.installed_monotonic_build
                    );
                }
                VerifyStatus::Verified(_) | VerifyStatus::ManualUpdateRequired { .. } => {
                    panic!("vector {} expected UpToDate, got {:?}", vec.id, out.status)
                }
            }
            assert_ok_versions_and_state(fixtures, vec, &out);
        }
        "manual_update_required" => {
            let out = res.unwrap_or_else(|e| panic!("vector {} failed: {e}", vec.id));
            match out.status {
                VerifyStatus::ManualUpdateRequired {
                    min_updater_version,
                    ..
                } => {
                    assert_eq!(Some(min_updater_version), vec.expected_min_updater_version);
                }
                VerifyStatus::Verified(_) | VerifyStatus::UpToDate { .. } => {
                    panic!("vector {} expected ManualUpdateRequired", vec.id)
                }
            }
            assert!(out.next_state.timestamp_json.is_some());
        }
        "error" => {
            let err = res.expect_err(&format!("vector {} expected error", vec.id));
            assert_eq!(
                Some(err.error.as_str()),
                vec.expected_error.as_deref(),
                "vector {}",
                vec.id
            );
            let expected_state = vec
                .expected_persisted_state
                .as_ref()
                .map(|cs| build_expected_state(fixtures, cs));
            assert_eq!(
                err.next_state.as_deref(),
                expected_state.as_ref(),
                "vector {} persisted error next_state mismatch",
                vec.id
            );
        }
        other => panic!("unexpected expected_outcome {other} in {}", vec.id),
    }
}

#[test]
fn shared_case_03_metadata_vectors() {
    let raw = std::fs::read_to_string(cases_dir().join("03_tuf_pq_vectors.json")).unwrap();
    let file: TufPqCaseFile = serde_json::from_str(&raw).unwrap();
    assert!(
        file.metadata_vectors.len() >= 50,
        "expected >= 50 metadata_vectors"
    );

    for vec in &file.metadata_vectors {
        let input = build_metadata_input(&file.fixtures, vec);
        let res = verify_metadata(&input);
        assert_metadata_vector_outcome(&file.fixtures, vec, res);
    }
}

// ============================================================================
// Live Deterministic Dual-Family PQ Sign + Verify Round-Trip
// ============================================================================

#[test]
fn live_deterministic_mldsa87_and_slhdsa_shake256s_root_round_trip() {
    use keepasswm_core_release_verify::build_tap21_v1_presign_message;
    use ml_dsa::{Keypair as _, MlDsa87};
    use pkcs8::EncodePublicKey;
    use pkcs8::der::pem::LineEnding;
    use serde_json::json;
    use slh_dsa::Shake256s;

    let ml_sk = ml_dsa::SigningKey::<MlDsa87>::from_seed(&[0x42_u8; 32].into());
    let ml_pem = ml_sk
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .unwrap();
    let ml_key_obj = json!({
        "keytype": "ml-dsa",
        "keyval": { "public": ml_pem },
        "scheme": "ml-dsa-87/1",
    });
    let ml_kid = Sha256Hex::digest_bytes(
        &canonicalize_json_bytes(ml_key_obj.to_string().as_bytes(), MAX_TARGETS_BYTES).unwrap(),
    )
    .to_hex_string();

    let slh_sk = slh_dsa::SigningKey::<Shake256s>::slh_keygen_internal(
        &[0x11_u8; 32],
        &[0x22_u8; 32],
        &[0x33_u8; 32],
    );
    let slh_pem = slh_sk
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .unwrap();
    let slh_key_obj = json!({
        "keytype": "kpwm-slh-dsa",
        "keyval": { "public": slh_pem },
        "scheme": "kpwm-slh-dsa-shake-256s/1",
    });
    let slh_kid = Sha256Hex::digest_bytes(
        &canonicalize_json_bytes(slh_key_obj.to_string().as_bytes(), MAX_TARGETS_BYTES).unwrap(),
    )
    .to_hex_string();

    let signed = json!({
        "_type": "root",
        "consistent_snapshot": true,
        "expires": "2047-01-01T00:00:00Z",
        "keys": { &ml_kid: ml_key_obj, &slh_kid: slh_key_obj },
        "roles": {
            "root": { "keyids": [&ml_kid, &slh_kid], "threshold": 2 },
            "snapshot": { "keyids": [&ml_kid, &slh_kid], "threshold": 2 },
            "targets": { "keyids": [&ml_kid, &slh_kid], "threshold": 2 },
            "timestamp": { "keyids": [&ml_kid, &slh_kid], "threshold": 2 },
        },
        "spec_version": "1.0.37",
        "version": 1,
    });
    let canon = canonicalize_json_bytes(signed.to_string().as_bytes(), MAX_TARGETS_BYTES).unwrap();
    let pre_msg = build_tap21_v1_presign_message(&canon);
    let ml_sig = ml_sk
        .expanded_key()
        .sign_deterministic(&pre_msg, &[])
        .unwrap();
    let slh_sig = slh_sk.try_sign_with_context(&pre_msg, &[], None).unwrap();

    let root_json = json!({
        "signed": signed,
        "signatures": [
            { "keyid": ml_kid, "sig": base16ct::lower::encode_string(&ml_sig.encode()) },
            { "keyid": slh_kid, "sig": base16ct::lower::encode_string(&slh_sig.to_bytes()) },
        ]
    })
    .to_string();

    let genesis = Sha256Hex::digest_bytes(root_json.as_bytes());
    let out = verify_root_chain(&VerifyRootChainInput {
        now_utc: UnixSeconds::new(1_800_000_000),
        expected_genesis_sha256: genesis,
        genesis_root_json: root_json.clone(),
        root_updates: Vec::new(),
    })
    .unwrap();
    assert_eq!(out.final_version.get(), 1);

    assert_live_targets_standalone(&root_json, &ml_sk, &slh_sk, &ml_kid, &slh_kid);
}

#[allow(clippy::unwrap_used, reason = "Integration test helper")]
fn assert_live_targets_standalone(
    root_json: &str,
    ml_sk: &ml_dsa::SigningKey<ml_dsa::MlDsa87>,
    slh_sk: &slh_dsa::SigningKey<slh_dsa::Shake256s>,
    ml_kid: &str,
    slh_kid: &str,
) {
    use keepasswm_core_release_verify::{
        TufVersion, VerifyError, build_tap21_v1_presign_message,
        verify_targets_against_root_ignoring_expiry, verify_targets_standalone,
    };
    use serde_json::json;

    let sign_targets = |version: u64, expires: &str| {
        let t_signed = json!({
            "_type": "targets",
            "expires": expires,
            "spec_version": "1.0.37",
            "version": version,
            "targets": {
                "stable/keepasswm-desktop/2.8.0-wm.12/app.AppImage": {
                    "custom": {
                        "android_package_id": null,
                        "android_version_code": null,
                        "artifact_kind": "appimage",
                        "channel": "stable",
                        "min_updater_version": "2.8.0-wm.10",
                        "monotonic_build": 42,
                        "platform": "linux-x86_64",
                        "repo": "keepasswm-desktop",
                        "version": "2.8.0-wm.12",
                    },
                    "hashes": { "sha256": Sha256Hex::digest_bytes(b"app").to_hex_string() },
                    "length": 3,
                }
            }
        });
        let c =
            canonicalize_json_bytes(t_signed.to_string().as_bytes(), MAX_TARGETS_BYTES).unwrap();
        let p = build_tap21_v1_presign_message(&c);
        let ms = ml_sk.expanded_key().sign_deterministic(&p, &[]).unwrap();
        let ss = slh_sk.try_sign_with_context(&p, &[], None).unwrap();
        json!({
            "signed": t_signed,
            "signatures": [
                { "keyid": ml_kid, "sig": base16ct::lower::encode_string(&ms.encode()) },
                { "keyid": slh_kid, "sig": base16ct::lower::encode_string(&ss.to_bytes()) },
            ]
        })
        .to_string()
    };

    let clean_v2 = sign_targets(2, "2030-01-01T00:00:00Z");
    let clean_expired_v1 = sign_targets(1, "2026-01-01T00:00:00Z");
    let now = UnixSeconds::new(1_800_000_000);
    assert_eq!(
        verify_targets_standalone(root_json, &clean_v2, now),
        Ok(TufVersion::new(2).unwrap())
    );
    assert_eq!(
        verify_targets_standalone(root_json, &clean_expired_v1, now),
        Err(VerifyError::TargetsExpired)
    );
    assert_eq!(
        verify_targets_against_root_ignoring_expiry(root_json, &clean_v2),
        Ok((TufVersion::new(2).unwrap(), Channel::Stable))
    );
    assert_eq!(
        verify_targets_against_root_ignoring_expiry(root_json, &clean_expired_v1),
        Ok((TufVersion::new(1).unwrap(), Channel::Stable))
    );
}

#[test]
fn live_deterministic_aliased_key_is_rejected_even_with_valid_signatures() {
    use keepasswm_core_release_verify::{VerifyError, build_tap21_v1_presign_message};
    use ml_dsa::{Keypair as _, MlDsa87};
    use pkcs8::EncodePublicKey;
    use pkcs8::der::pem::LineEnding;
    use serde_json::json;
    use slh_dsa::Shake256s;

    let ml_sk = ml_dsa::SigningKey::<MlDsa87>::from_seed(&[0x42_u8; 32].into());
    let ml_pem = ml_sk
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .unwrap();
    let ml_key_obj = json!({
        "keytype": "ml-dsa",
        "keyval": { "public": ml_pem },
        "scheme": "ml-dsa-87/1",
    });
    let ml_kid = Sha256Hex::digest_bytes(
        &canonicalize_json_bytes(ml_key_obj.to_string().as_bytes(), MAX_TARGETS_BYTES).unwrap(),
    )
    .to_hex_string();

    // Same ML-DSA-87 public key registered under a second distinct keyid via an extra metadata field.
    let ml_alias_obj = json!({
        "keytype": "ml-dsa",
        "keyval": { "public": ml_pem },
        "scheme": "ml-dsa-87/1",
        "x_alias": "dup",
    });
    let ml_alias_kid = Sha256Hex::digest_bytes(
        &canonicalize_json_bytes(ml_alias_obj.to_string().as_bytes(), MAX_TARGETS_BYTES).unwrap(),
    )
    .to_hex_string();
    assert_ne!(ml_kid, ml_alias_kid);

    let slh_sk = slh_dsa::SigningKey::<Shake256s>::slh_keygen_internal(
        &[0x11_u8; 32],
        &[0x22_u8; 32],
        &[0x33_u8; 32],
    );
    let slh_pem = slh_sk
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .unwrap();
    let slh_key_obj = json!({
        "keytype": "kpwm-slh-dsa",
        "keyval": { "public": slh_pem },
        "scheme": "kpwm-slh-dsa-shake-256s/1",
    });
    let slh_kid = Sha256Hex::digest_bytes(
        &canonicalize_json_bytes(slh_key_obj.to_string().as_bytes(), MAX_TARGETS_BYTES).unwrap(),
    )
    .to_hex_string();

    let signed = json!({
        "_type": "root",
        "consistent_snapshot": true,
        "expires": "2047-01-01T00:00:00Z",
        "keys": {
            &ml_kid: ml_key_obj,
            &ml_alias_kid: ml_alias_obj,
            &slh_kid: slh_key_obj,
        },
        "roles": {
            "root": { "keyids": [&ml_kid, &ml_alias_kid, &slh_kid], "threshold": 3 },
            "snapshot": { "keyids": [&ml_kid, &slh_kid], "threshold": 2 },
            "targets": { "keyids": [&ml_kid, &slh_kid], "threshold": 2 },
            "timestamp": { "keyids": [&ml_kid, &slh_kid], "threshold": 2 },
        },
        "spec_version": "1.0.37",
        "version": 1,
    });
    let canon = canonicalize_json_bytes(signed.to_string().as_bytes(), MAX_TARGETS_BYTES).unwrap();
    let pre_msg = build_tap21_v1_presign_message(&canon);
    let ml_sig = ml_sk
        .expanded_key()
        .sign_deterministic(&pre_msg, &[])
        .unwrap();
    let slh_sig = slh_sk.try_sign_with_context(&pre_msg, &[], None).unwrap();
    let ml_sig_hex = base16ct::lower::encode_string(&ml_sig.encode());

    let root_json = json!({
        "signed": signed,
        "signatures": [
            { "keyid": ml_kid, "sig": ml_sig_hex },
            { "keyid": ml_alias_kid, "sig": ml_sig_hex },
            { "keyid": slh_kid, "sig": base16ct::lower::encode_string(&slh_sig.to_bytes()) },
        ]
    })
    .to_string();

    let genesis = Sha256Hex::digest_bytes(root_json.as_bytes());
    let err = verify_root_chain(&VerifyRootChainInput {
        now_utc: UnixSeconds::new(1_800_000_000),
        expected_genesis_sha256: genesis,
        genesis_root_json: root_json,
        root_updates: Vec::new(),
    })
    .unwrap_err();
    assert_eq!(err, VerifyError::InvalidKeyId);
}

// ============================================================================
// File 04: Official NIST ACVP (FIPS 204 / FIPS 205) & Independent Interop
// ============================================================================

#[derive(Debug, Deserialize)]
struct NistAcvpAndInteropCaseFile {
    rules: u32,
    kind: String,
    nist_acvp_vectors: Vec<NistAcvpVector>,
    rfc_spki_vectors: Vec<RfcSpkiVector>,
    independent_tap21_signature_vectors: Vec<IndependentTap21SigVector>,
    independent_dual_family_root_vectors: Vec<IndependentDualFamilyRootVector>,
}

#[derive(Debug, Deserialize)]
struct NistAcvpVector {
    id: String,
    algorithm: String,
    mode: String,
    pk_hex: String,
    message_hex: String,
    context_hex: String,
    signature_hex: String,
    expected_valid: bool,
}

#[derive(Debug, Deserialize)]
struct RfcSpkiVector {
    id: String,
    keytype: String,
    scheme: String,
    expected_oid: String,
    expected_raw_key_len: usize,
    public_pem: String,
}

#[derive(Debug, Deserialize)]
struct IndependentTap21SigVector {
    id: String,
    keytype: String,
    scheme: String,
    keyid: String,
    public_pem: String,
    payload_hex: String,
    signature_hex: String,
    expected_valid: bool,
}

#[derive(Debug, Deserialize)]
struct IndependentDualFamilyRootVector {
    id: String,
    now_utc: i64,
    expected_genesis_sha256: String,
    root_json: String,
    expected_ok: bool,
    expected_error: Option<String>,
}

#[allow(
    clippy::unwrap_used,
    reason = "Test helper loading validated committed shared test vectors"
)]
fn load_case_04() -> NistAcvpAndInteropCaseFile {
    let raw =
        std::fs::read_to_string(cases_dir().join("04_nist_acvp_and_interop_vectors.json")).unwrap();
    let file: NistAcvpAndInteropCaseFile = serde_json::from_str(&raw).unwrap();
    assert_eq!(file.rules, 1);
    assert_eq!(file.kind, "nist_acvp_and_interop");
    file
}

#[test]
fn shared_case_04_nist_acvp_fips204_and_fips205_vectors() {
    use keepasswm_core_release_verify::{
        ML_DSA_87_PUBLIC_KEY_LEN, OID_ML_DSA_87, OID_SLH_DSA_SHAKE_256S,
        SLH_DSA_SHAKE_256S_PUBLIC_KEY_LEN,
    };
    use ml_dsa::MlDsa87;
    use pkcs8::der::asn1::BitStringRef;
    use pkcs8::der::{Decode as _, Encode as _};
    use pkcs8::{AlgorithmIdentifierRef, SubjectPublicKeyInfoRef};
    use slh_dsa::Shake256s;

    let file = load_case_04();
    assert_eq!(file.nist_acvp_vectors.len(), 10);

    for vec in &file.nist_acvp_vectors {
        assert!(
            matches!(vec.mode.as_str(), "external_pure" | "external_prehash"),
            "unexpected mode {} in vector {}",
            vec.mode,
            vec.id
        );
        if vec.mode == "external_prehash" {
            assert!(
                !vec.expected_valid,
                "preHash vector {} must be rejected by pure FIPS 204/205 verifier",
                vec.id
            );
        }
        let pk_bytes = base16ct::lower::decode_vec(&vec.pk_hex).unwrap();
        let msg_bytes = base16ct::lower::decode_vec(&vec.message_hex).unwrap();
        let ctx_bytes = base16ct::lower::decode_vec(&vec.context_hex).unwrap();
        let sig_bytes = base16ct::lower::decode_vec(&vec.signature_hex).unwrap();

        match vec.algorithm.as_str() {
            "ML-DSA-87" => {
                assert_eq!(pk_bytes.len(), ML_DSA_87_PUBLIC_KEY_LEN);
                let spki_der = SubjectPublicKeyInfoRef {
                    algorithm: AlgorithmIdentifierRef {
                        oid: OID_ML_DSA_87,
                        parameters: None,
                    },
                    subject_public_key: BitStringRef::from_bytes(&pk_bytes).unwrap(),
                }
                .to_der()
                .unwrap();
                let spki = SubjectPublicKeyInfoRef::from_der(&spki_der).unwrap();
                let vk = ml_dsa::VerifyingKey::<MlDsa87>::try_from(spki).unwrap();
                let sig = ml_dsa::Signature::<MlDsa87>::try_from(sig_bytes.as_slice()).unwrap();
                assert_eq!(
                    vk.verify_with_context(&msg_bytes, &ctx_bytes, &sig),
                    vec.expected_valid,
                    "NIST ACVP ML-DSA-87 mismatch for {}",
                    vec.id
                );
            }
            "SLH-DSA-SHAKE-256s" => {
                assert_eq!(pk_bytes.len(), SLH_DSA_SHAKE_256S_PUBLIC_KEY_LEN);
                let spki_der = SubjectPublicKeyInfoRef {
                    algorithm: AlgorithmIdentifierRef {
                        oid: OID_SLH_DSA_SHAKE_256S,
                        parameters: None,
                    },
                    subject_public_key: BitStringRef::from_bytes(&pk_bytes).unwrap(),
                }
                .to_der()
                .unwrap();
                let spki = SubjectPublicKeyInfoRef::from_der(&spki_der).unwrap();
                assert_eq!(spki.algorithm.oid, OID_SLH_DSA_SHAKE_256S);
                assert!(spki.algorithm.parameters.is_none());
                let raw_pk = spki.subject_public_key.as_bytes().unwrap();
                let vk = slh_dsa::VerifyingKey::<Shake256s>::try_from(raw_pk).unwrap();
                let sig = slh_dsa::Signature::<Shake256s>::try_from(sig_bytes.as_slice()).unwrap();
                assert_eq!(
                    vk.try_verify_with_context(&msg_bytes, &ctx_bytes, &sig)
                        .is_ok(),
                    vec.expected_valid,
                    "NIST ACVP SLH-DSA-SHAKE-256s mismatch for {}",
                    vec.id
                );
            }
            other => panic!("unexpected NIST ACVP algorithm {other} in {}", vec.id),
        }
    }
}

#[test]
fn shared_case_04_rfc_spki_and_independent_interop_vectors() {
    use keepasswm_core_release_verify::{
        OID_ML_DSA_87, OID_SLH_DSA_SHAKE_256S, build_tap21_v1_presign_message,
    };
    use ml_dsa::MlDsa87;
    use pkcs8::SubjectPublicKeyInfoRef;
    use pkcs8::der::{Decode as _, pem};
    use serde_json::json;
    use slh_dsa::Shake256s;

    let file = load_case_04();

    // 1. Official IETF RFC 9881 Appendix C.2 ML-DSA-87 SPKI PEM
    for vec in &file.rfc_spki_vectors {
        let (label, der_bytes) = pem::decode_vec(vec.public_pem.as_bytes()).unwrap();
        assert_eq!(label, "PUBLIC KEY", "vector {}", vec.id);
        let spki = SubjectPublicKeyInfoRef::from_der(&der_bytes).unwrap();
        assert!(spki.algorithm.parameters.is_none(), "vector {}", vec.id);
        assert_eq!(spki.algorithm.oid.to_string(), vec.expected_oid);
        let raw_key = spki.subject_public_key.as_bytes().unwrap();
        assert_eq!(raw_key.len(), vec.expected_raw_key_len);
        assert_eq!(vec.keytype, "ml-dsa");
        assert_eq!(vec.scheme, "ml-dsa-87/1");
        let _vk = ml_dsa::VerifyingKey::<MlDsa87>::try_from(spki).unwrap();
    }

    // 2. Independent TAP 21 v1 vectors (securesystemslib, OpenSSL 4.0.3, Cloudflare CIRCL v1.6.5)
    for vec in &file.independent_tap21_signature_vectors {
        let key_obj = json!({
            "keytype": vec.keytype,
            "keyval": { "public": vec.public_pem },
            "scheme": vec.scheme,
        });
        let calc_kid = Sha256Hex::digest_bytes(
            &canonicalize_json_bytes(key_obj.to_string().as_bytes(), MAX_TARGETS_BYTES).unwrap(),
        )
        .to_hex_string();
        assert_eq!(calc_kid, vec.keyid, "OLPC keyid mismatch for {}", vec.id);

        let (label, der_bytes) = pem::decode_vec(vec.public_pem.as_bytes()).unwrap();
        assert_eq!(label, "PUBLIC KEY", "vector {}", vec.id);
        let spki = SubjectPublicKeyInfoRef::from_der(&der_bytes).unwrap();
        assert!(spki.algorithm.parameters.is_none(), "vector {}", vec.id);

        let payload = base16ct::lower::decode_vec(&vec.payload_hex).unwrap();
        let pre_msg = build_tap21_v1_presign_message(&payload);
        let sig_bytes = base16ct::lower::decode_vec(&vec.signature_hex).unwrap();

        let actual = match vec.scheme.as_str() {
            "ml-dsa-87/1" => {
                assert_eq!(spki.algorithm.oid, OID_ML_DSA_87);
                let vk = ml_dsa::VerifyingKey::<MlDsa87>::try_from(spki).unwrap();
                let sig = ml_dsa::Signature::<MlDsa87>::try_from(sig_bytes.as_slice()).unwrap();
                vk.verify_with_context(&pre_msg, &[], &sig)
            }
            "kpwm-slh-dsa-shake-256s/1" => {
                assert_eq!(spki.algorithm.oid, OID_SLH_DSA_SHAKE_256S);
                let raw_pk = spki.subject_public_key.as_bytes().unwrap();
                let vk = slh_dsa::VerifyingKey::<Shake256s>::try_from(raw_pk).unwrap();
                let sig = slh_dsa::Signature::<Shake256s>::try_from(sig_bytes.as_slice()).unwrap();
                vk.try_verify_with_context(&pre_msg, &[], &sig).is_ok()
            }
            other => panic!("unexpected scheme {other} in {}", vec.id),
        };
        assert_eq!(
            actual, vec.expected_valid,
            "independent TAP 21 verification mismatch for {}",
            vec.id
        );
    }

    // 3. Full end-to-end dual-family TUF 1.root.json signed independently by OpenSSL 4.0.3 + CIRCL v1.6.5
    for vec in &file.independent_dual_family_root_vectors {
        let res = verify_root_chain(&VerifyRootChainInput {
            now_utc: UnixSeconds::new(vec.now_utc),
            expected_genesis_sha256: Sha256Hex::parse(&vec.expected_genesis_sha256).unwrap(),
            genesis_root_json: vec.root_json.clone(),
            root_updates: Vec::new(),
        });
        if vec.expected_ok {
            let out = res.unwrap_or_else(|e| panic!("interop root {} failed: {e}", vec.id));
            assert_eq!(out.final_version.get(), 1, "vector {}", vec.id);
        } else {
            let err = res.expect_err(&format!("interop root {} expected error", vec.id));
            assert_eq!(
                Some(err.as_str()),
                vec.expected_error.as_deref(),
                "vector {}",
                vec.id
            );
        }
    }
}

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
    expected_outcome: String, // "verified" | "manual_update_required" | "error"
    expected_error: Option<String>,
    expected_root_version: Option<u64>,
    expected_timestamp_version: Option<u64>,
    expected_snapshot_version: Option<u64>,
    expected_targets_version: Option<u64>,
    expected_min_updater_version: Option<String>,
}

fn fixture<'a>(map: &'a BTreeMap<String, String>, key: &str) -> &'a str {
    map.get(key).map_or("", String::as_str)
}

#[test]
fn shared_case_03_root_chain_vectors() {
    let raw = std::fs::read_to_string(cases_dir().join("03_tuf_pq_vectors.json")).unwrap();
    let file: TufPqCaseFile = serde_json::from_str(&raw).unwrap();
    assert_eq!(file.rules, 1);
    assert_eq!(file.kind, "tuf_pq_vectors");
    assert!(
        file.root_chain_vectors.len() >= 6,
        "expected >= 6 root_chain_vectors"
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
    let cached_state = vec.cached_state.as_ref().map(|cs| ChannelState {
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
    });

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

#[test]
fn shared_case_03_metadata_vectors() {
    let raw = std::fs::read_to_string(cases_dir().join("03_tuf_pq_vectors.json")).unwrap();
    let file: TufPqCaseFile = serde_json::from_str(&raw).unwrap();
    assert!(
        file.metadata_vectors.len() >= 35,
        "expected >= 35 metadata_vectors"
    );

    for vec in &file.metadata_vectors {
        let input = build_metadata_input(&file.fixtures, vec);
        let res = verify_metadata(&input);
        match vec.expected_outcome.as_str() {
            "verified" => {
                let out = res.unwrap_or_else(|e| panic!("vector {} failed: {e}", vec.id));
                assert!(
                    matches!(out.status, VerifyStatus::Verified(_)),
                    "vector {} expected Verified, got {:?}",
                    vec.id,
                    out.status
                );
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
                    VerifyStatus::Verified(_) => {
                        panic!("vector {} expected ManualUpdateRequired", vec.id)
                    }
                }
                assert!(out.next_state.timestamp_json.is_some());
            }
            "error" => {
                let err = res.expect_err(&format!("vector {} expected error", vec.id));
                assert_eq!(
                    Some(err.as_str()),
                    vec.expected_error.as_deref(),
                    "vector {}",
                    vec.id
                );
            }
            other => panic!("unexpected expected_outcome {other} in {}", vec.id),
        }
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
        genesis_root_json: root_json,
        root_updates: Vec::new(),
    })
    .unwrap();
    assert_eq!(out.final_version.get(), 1);
}

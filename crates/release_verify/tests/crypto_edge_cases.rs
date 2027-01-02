#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "Integration test suite constructing and mutating test fixtures"
)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use keepasswm_core_release_verify::{
    Channel, ChannelState, MAX_ROOT_BYTES, MAX_ROOT_ROTATIONS, MAX_SNAPSHOT_BYTES,
    MAX_TARGETS_BYTES, MAX_TIMESTAMP_BYTES, MonotonicBuild, Sha256Hex, TargetExpectation,
    UnixSeconds, VerifyError, VerifyMetadataError, VerifyMetadataInput, VerifyMetadataOutput,
    VerifyRootChainInput, VerifyStatus, verify_metadata, verify_root_chain,
};
use pkcs8::der::Decode as _;
use pkcs8::der::Encode as _;
use pkcs8::der::pem::{self, LineEnding};
use pkcs8::{AlgorithmIdentifierRef, ObjectIdentifier, SubjectPublicKeyInfoRef};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Debug, Deserialize)]
struct FixtureFile {
    fixtures: BTreeMap<String, String>,
}

fn load_fixtures() -> BTreeMap<String, String> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../cases/release_verify/03_tuf_pq_vectors.json");
    let raw = std::fs::read_to_string(path).unwrap();
    let parsed: FixtureFile = serde_json::from_str(&raw).unwrap();
    parsed.fixtures
}

fn err_code(res: Result<VerifyMetadataOutput, VerifyMetadataError>) -> VerifyError {
    res.unwrap_err().error
}

fn base_input(fixtures: &BTreeMap<String, String>) -> VerifyMetadataInput {
    let root = fixtures.get("stable_root_v1").unwrap().clone();
    let genesis_sha = Sha256Hex::digest_bytes(root.as_bytes());
    VerifyMetadataInput {
        now_utc: UnixSeconds::new(1_800_000_000),
        channel: Channel::Stable,
        embedded_genesis_sha256: genesis_sha,
        embedded_root_json: root,
        cached_state: None,
        fetched_root_updates: Vec::new(),
        fetched_timestamp_json: fixtures.get("stable_timestamp_v1").unwrap().clone(),
        fetched_snapshot_json: Some(fixtures.get("stable_snapshot_v1").unwrap().clone()),
        fetched_targets_json: Some(fixtures.get("stable_targets_v1").unwrap().clone()),
        expected_target: TargetExpectation {
            target_path:
                "stable/keepasswm-desktop/2.8.0-wm.12/KeePassWM-2.8.0-wm.12-x86_64.AppImage"
                    .to_owned(),
            repo: "keepasswm-desktop".to_owned(),
            platform: "linux-x86_64".to_owned(),
            artifact_kind: "appimage".to_owned(),
            installed_version: "2.8.0-wm.11".to_owned(),
            installed_monotonic_build: MonotonicBuild::new(41).unwrap(),
            allow_same_version: false,
            android_package_id: None,
            installed_android_version_code: None,
        },
    }
}

fn mutate_root_key_obj(
    root_json: &str,
    target_keytype: &str,
    mutate: impl FnOnce(&mut Value),
) -> String {
    let mut doc: Value = serde_json::from_str(root_json).unwrap();
    let keys = doc["signed"]["keys"].as_object_mut().unwrap();
    let old_kid = keys
        .iter()
        .find(|(_, v)| v["keytype"] == target_keytype)
        .map(|(k, _)| k.clone())
        .unwrap();
    let mut key_obj = keys.remove(&old_kid).unwrap();
    mutate(&mut key_obj);
    let canon = keepasswm_core_release_verify::canonicalize_json_bytes(
        key_obj.to_string().as_bytes(),
        MAX_ROOT_BYTES,
    )
    .unwrap();
    let new_kid = Sha256Hex::digest_bytes(&canon).to_hex_string();
    keys.insert(new_kid, key_obj);
    serde_json::to_string(&doc).unwrap()
}

fn rewrite_spki_pem(pem_str: &str, new_oid: ObjectIdentifier, add_null_param: bool) -> String {
    let (_, der_bytes) = pem::decode_vec(pem_str.as_bytes()).unwrap();
    let spki = SubjectPublicKeyInfoRef::from_der(&der_bytes).unwrap();
    let null_der = [0x05_u8, 0x00_u8];
    let params = if add_null_param {
        Some(pkcs8::der::AnyRef::from_der(&null_der).unwrap())
    } else {
        None
    };
    let rewritten = SubjectPublicKeyInfoRef {
        algorithm: AlgorithmIdentifierRef {
            oid: new_oid,
            parameters: params,
        },
        subject_public_key: spki.subject_public_key,
    };
    let out_der = rewritten.to_der().unwrap();
    pem::encode_string("PUBLIC KEY", LineEnding::LF, &out_der).unwrap()
}

#[test]
fn rejects_spki_null_parameters_wrong_oids_wrong_pem_labels_and_bad_schemes() {
    let fixtures = load_fixtures();
    let base_root = fixtures.get("stable_root_v1").unwrap();

    // 1. ASN.1 NULL AlgorithmIdentifier parameter MUST be rejected for BOTH ML-DSA-87 and SLH-DSA-SHAKE-256s
    for (kt, oid) in [
        ("ml-dsa", keepasswm_core_release_verify::OID_ML_DSA_87),
        (
            "kpwm-slh-dsa",
            keepasswm_core_release_verify::OID_SLH_DSA_SHAKE_256S,
        ),
    ] {
        let mut input = base_input(&fixtures);
        input.embedded_root_json = mutate_root_key_obj(base_root, kt, |obj| {
            let old_pem = obj["keyval"]["public"].as_str().unwrap().to_owned();
            obj["keyval"]["public"] = Value::String(rewrite_spki_pem(&old_pem, oid, true));
        });
        input.embedded_genesis_sha256 =
            Sha256Hex::digest_bytes(input.embedded_root_json.as_bytes());
        assert_eq!(
            err_code(verify_metadata(&input)),
            VerifyError::InvalidPublicKey,
            "NULL SPKI param must fail for {kt}"
        );
    }

    // 2. Mismatched OID (ML-DSA-65 OID in ml-dsa-87/1; ML-DSA-87 OID in kpwm-slh-dsa-shake-256s/1)
    let ml_dsa_65_oid = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");
    for (kt, wrong_oid) in [
        ("ml-dsa", ml_dsa_65_oid),
        ("kpwm-slh-dsa", keepasswm_core_release_verify::OID_ML_DSA_87),
    ] {
        let mut input = base_input(&fixtures);
        input.embedded_root_json = mutate_root_key_obj(base_root, kt, |obj| {
            let old_pem = obj["keyval"]["public"].as_str().unwrap().to_owned();
            obj["keyval"]["public"] = Value::String(rewrite_spki_pem(&old_pem, wrong_oid, false));
        });
        input.embedded_genesis_sha256 =
            Sha256Hex::digest_bytes(input.embedded_root_json.as_bytes());
        assert_eq!(
            err_code(verify_metadata(&input)),
            VerifyError::InvalidPublicKey,
            "wrong OID must fail for {kt}"
        );
    }

    // 3. Wrong PEM label ("PRIVATE KEY") & malformed PEM
    for bad_pem in [
        "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
        "not-a-pem",
    ] {
        let mut input = base_input(&fixtures);
        input.embedded_root_json = mutate_root_key_obj(base_root, "ml-dsa", |obj| {
            obj["keyval"]["public"] = Value::String(bad_pem.to_owned());
        });
        input.embedded_genesis_sha256 =
            Sha256Hex::digest_bytes(input.embedded_root_json.as_bytes());
        assert_eq!(
            err_code(verify_metadata(&input)),
            VerifyError::InvalidPublicKey
        );
    }

    // 4. Unsupported/disallowed/mismatched schemes
    for (kt, sc) in [
        ("ml-dsa", "ml-dsa-87/2"),
        ("ml-dsa", "ml-dsa-87/01"),
        ("ml-dsa", "ml-dsa-87"),
        ("ml-dsa", "ml-dsa-65/1"),
        ("kpwm-slh-dsa", "kpwm-slh-dsa-shake-256s/2"),
        ("kpwm-slh-dsa", "kpwm-slh-dsa-shake-256s/01"),
        ("other", "ml-dsa-87/1"),
        ("other", "kpwm-slh-dsa-shake-256s/1"),
        ("ed25519", "ed25519"),
        ("rsa", "rsassa-pss-sha256"),
        ("ecdsa", "ecdsa-sha2-nistp256"),
        ("", "ml-dsa-87/1"),
        ("ml-dsa", ""),
    ] {
        let mut input = base_input(&fixtures);
        input.embedded_root_json = mutate_root_key_obj(base_root, "ml-dsa", |obj| {
            obj["keytype"] = Value::String(kt.to_owned());
            obj["scheme"] = Value::String(sc.to_owned());
        });
        input.embedded_genesis_sha256 =
            Sha256Hex::digest_bytes(input.embedded_root_json.as_bytes());
        assert_eq!(
            err_code(verify_metadata(&input)),
            VerifyError::UnsupportedKeyScheme,
            "expected UnsupportedKeyScheme for ({kt}, {sc})"
        );
    }
}

#[test]
fn rejects_keyid_computed_with_rfc8259_escaped_pem_newlines() {
    let fixtures = load_fixtures();
    let mut doc: Value = serde_json::from_str(fixtures.get("stable_root_v1").unwrap()).unwrap();
    let keys = doc["signed"]["keys"].as_object_mut().unwrap();
    let old_kid = keys.keys().next().unwrap().clone();
    let key_obj = keys.remove(&old_kid).unwrap();
    // Standard serde_json escapes LF as `\n` instead of OLPC raw 0x0A -> different SHA-256!
    let rfc8259_bytes = serde_json::to_vec(&key_obj).unwrap();
    let wrong_kid = Sha256Hex::digest_bytes(&rfc8259_bytes).to_hex_string();
    assert_ne!(wrong_kid, old_kid);
    keys.insert(wrong_kid, key_obj);

    let mut input = base_input(&fixtures);
    input.embedded_root_json = serde_json::to_string(&doc).unwrap();
    input.embedded_genesis_sha256 = Sha256Hex::digest_bytes(input.embedded_root_json.as_bytes());
    let err = verify_metadata(&input).unwrap_err();
    assert_eq!(err.error, VerifyError::KeyIdMismatch);
    assert!(err.next_state.is_none());
}

#[test]
fn rejects_oversized_metadata_and_excessive_root_rotations() {
    let fixtures = load_fixtures();

    // Oversized root -> fails before Step 1 persist point (next_state: None)
    let mut input = base_input(&fixtures);
    input.embedded_root_json = " ".repeat(MAX_ROOT_BYTES + 1);
    let err = verify_metadata(&input).unwrap_err();
    assert_eq!(err.error, VerifyError::OversizedMetadata);
    assert!(err.next_state.is_none());

    // Oversized timestamp
    let mut input = base_input(&fixtures);
    input.fetched_timestamp_json = " ".repeat(MAX_TIMESTAMP_BYTES + 1);
    assert_eq!(
        err_code(verify_metadata(&input)),
        VerifyError::OversizedMetadata
    );

    // Oversized snapshot
    let mut input = base_input(&fixtures);
    input.fetched_snapshot_json = Some(" ".repeat(MAX_SNAPSHOT_BYTES + 1));
    assert_eq!(
        err_code(verify_metadata(&input)),
        VerifyError::OversizedMetadata
    );

    // Oversized targets
    let mut input = base_input(&fixtures);
    input.fetched_targets_json = Some(" ".repeat(MAX_TARGETS_BYTES + 1));
    assert_eq!(
        err_code(verify_metadata(&input)),
        VerifyError::OversizedMetadata
    );

    // > MAX_ROOT_ROTATIONS (33) in both verify_metadata and verify_root_chain
    let mut input = base_input(&fixtures);
    let r2 = fixtures.get("stable_root_v2_same_keys").unwrap().clone();
    input.fetched_root_updates = vec![r2.clone(); MAX_ROOT_ROTATIONS + 1];
    assert_eq!(
        err_code(verify_metadata(&input)),
        VerifyError::TooManyRootRotations
    );

    let chain_res = verify_root_chain(&VerifyRootChainInput {
        now_utc: UnixSeconds::new(1_800_000_000),
        expected_genesis_sha256: input.embedded_genesis_sha256,
        genesis_root_json: input.embedded_root_json,
        root_updates: vec![r2; MAX_ROOT_ROTATIONS + 1],
    });
    assert_eq!(chain_res, Err(VerifyError::TooManyRootRotations));
}

#[test]
fn rejects_envelope_schema_type_spec_version_threshold_and_sig_format_errors() {
    let fixtures = load_fixtures();
    let base_root = fixtures.get("stable_root_v1").unwrap();

    // Unknown top-level envelope key
    let mut doc: Value = serde_json::from_str(base_root).unwrap();
    doc.as_object_mut()
        .unwrap()
        .insert("extra".into(), json!(1));
    let mut input = base_input(&fixtures);
    input.embedded_root_json = serde_json::to_string(&doc).unwrap();
    assert_eq!(
        err_code(verify_metadata(&input)),
        VerifyError::InvalidMetadataEnvelope
    );

    // consistent_snapshot: false
    let mut doc: Value = serde_json::from_str(base_root).unwrap();
    doc["signed"]["consistent_snapshot"] = json!(false);
    let mut input = base_input(&fixtures);
    input.embedded_root_json = serde_json::to_string(&doc).unwrap();
    assert_eq!(
        err_code(verify_metadata(&input)),
        VerifyError::ConsistentSnapshotRequired
    );

    // Wrong _type
    let mut doc: Value = serde_json::from_str(base_root).unwrap();
    doc["signed"]["_type"] = json!("targets");
    let mut input = base_input(&fixtures);
    input.embedded_root_json = serde_json::to_string(&doc).unwrap();
    assert_eq!(
        err_code(verify_metadata(&input)),
        VerifyError::MetadataTypeMismatch
    );

    // Unsupported spec_version (2.0.0 and pre-release 1.0.0-alpha)
    for bad_spec in ["2.0.0", "1.0.0-alpha", "1.0"] {
        let mut doc: Value = serde_json::from_str(base_root).unwrap();
        doc["signed"]["spec_version"] = json!(bad_spec);
        let mut input = base_input(&fixtures);
        input.embedded_root_json = serde_json::to_string(&doc).unwrap();
        assert_eq!(
            err_code(verify_metadata(&input)),
            VerifyError::UnsupportedSpecVersion,
            "expected UnsupportedSpecVersion for {bad_spec}"
        );
    }

    // Role threshold < 2
    let mut doc: Value = serde_json::from_str(base_root).unwrap();
    doc["signed"]["roles"]["timestamp"]["threshold"] = json!(1);
    let mut input = base_input(&fixtures);
    input.embedded_root_json = serde_json::to_string(&doc).unwrap();
    assert_eq!(
        err_code(verify_metadata(&input)),
        VerifyError::InsufficientRoleThreshold
    );

    // Duplicate keyid in role.keyids
    let mut doc: Value = serde_json::from_str(base_root).unwrap();
    let first = doc["signed"]["roles"]["timestamp"]["keyids"][0].clone();
    doc["signed"]["roles"]["timestamp"]["keyids"] = json!([first.clone(), first]);
    let mut input = base_input(&fixtures);
    input.embedded_root_json = serde_json::to_string(&doc).unwrap();
    assert_eq!(err_code(verify_metadata(&input)), VerifyError::InvalidKeyId);

    // Invalid signature format (bad hex / truncated signature) on timestamp
    let mut ts_doc: Value =
        serde_json::from_str(fixtures.get("stable_timestamp_v1").unwrap()).unwrap();
    ts_doc["signatures"][0]["sig"] = json!("deadbeef");
    let mut input = base_input(&fixtures);
    input.fetched_timestamp_json = serde_json::to_string(&ts_doc).unwrap();
    assert_eq!(
        err_code(verify_metadata(&input)),
        VerifyError::InvalidSignatureFormat
    );

    // Uppercase hex signature rejected
    let mut ts_doc: Value =
        serde_json::from_str(fixtures.get("stable_timestamp_v1").unwrap()).unwrap();
    let upper = ts_doc["signatures"][0]["sig"]
        .as_str()
        .unwrap()
        .to_ascii_uppercase();
    ts_doc["signatures"][0]["sig"] = json!(upper);
    let mut input = base_input(&fixtures);
    input.fetched_timestamp_json = serde_json::to_string(&ts_doc).unwrap();
    assert_eq!(
        err_code(verify_metadata(&input)),
        VerifyError::InvalidSignatureFormat
    );
}

#[test]
fn rejects_snapshot_and_targets_length_digest_missing_and_target_mismatch_errors() {
    let fixtures = load_fixtures();

    // Missing fetched snapshot when no cache
    let mut input = base_input(&fixtures);
    input.fetched_snapshot_json = None;
    assert_eq!(
        err_code(verify_metadata(&input)),
        VerifyError::SnapshotMetaMissing
    );

    // Snapshot length mismatch
    let mut input = base_input(&fixtures);
    input.fetched_snapshot_json = Some(format!("{} ", fixtures.get("stable_snapshot_v1").unwrap()));
    assert_eq!(
        err_code(verify_metadata(&input)),
        VerifyError::SnapshotLengthMismatch
    );

    // Snapshot digest mismatch (same length, 1 byte altered)
    let mut input = base_input(&fixtures);
    let mut snap_bytes = fixtures
        .get("stable_snapshot_v1")
        .unwrap()
        .clone()
        .into_bytes();
    let last = snap_bytes.len() - 1;
    snap_bytes[last] = b' ';
    input.fetched_snapshot_json = Some(String::from_utf8(snap_bytes).unwrap());
    assert_eq!(
        err_code(verify_metadata(&input)),
        VerifyError::SnapshotDigestMismatch
    );

    // Missing fetched targets when no cache
    let mut input = base_input(&fixtures);
    input.fetched_targets_json = None;
    assert_eq!(
        err_code(verify_metadata(&input)),
        VerifyError::TargetsMetaMissing
    );

    // Targets length mismatch
    let mut input = base_input(&fixtures);
    input.fetched_targets_json = Some(format!("{} ", fixtures.get("stable_targets_v1").unwrap()));
    assert_eq!(
        err_code(verify_metadata(&input)),
        VerifyError::TargetsLengthMismatch
    );

    // Targets digest mismatch (same length, 1 byte altered)
    let mut input = base_input(&fixtures);
    let mut tgt_bytes = fixtures
        .get("stable_targets_v1")
        .unwrap()
        .clone()
        .into_bytes();
    let last = tgt_bytes.len() - 1;
    tgt_bytes[last] = b' ';
    input.fetched_targets_json = Some(String::from_utf8(tgt_bytes).unwrap());
    assert_eq!(
        err_code(verify_metadata(&input)),
        VerifyError::TargetsDigestMismatch
    );
}

#[test]
fn rejects_target_metadata_android_and_cached_root_genesis_mismatches() {
    let fixtures = load_fixtures();

    // Target not found
    let mut input = base_input(&fixtures);
    input.expected_target.target_path =
        "stable/keepasswm-desktop/2.8.0-wm.99/nonexistent.AppImage".to_owned();
    assert_eq!(
        err_code(verify_metadata(&input)),
        VerifyError::TargetNotFound
    );

    // Platform mismatch
    let mut input = base_input(&fixtures);
    input.expected_target.platform = "macos-arm64".to_owned();
    assert_eq!(
        err_code(verify_metadata(&input)),
        VerifyError::TargetMetadataMismatch
    );

    // Artifact kind mismatch
    let mut input = base_input(&fixtures);
    input.expected_target.artifact_kind = "deb".to_owned();
    assert_eq!(
        err_code(verify_metadata(&input)),
        VerifyError::TargetMetadataMismatch
    );

    // Android partial expectation (package_id without version_code) -> InvalidInput
    let mut input = base_input(&fixtures);
    input.expected_target.android_package_id = Some("io.github.wmdanor.keepasswm".to_owned());
    input.expected_target.installed_android_version_code = None;
    assert_eq!(err_code(verify_metadata(&input)), VerifyError::InvalidInput);

    // Android expectation on desktop target (missing custom android fields) -> TargetMetadataMismatch
    let mut input = base_input(&fixtures);
    input.expected_target.android_package_id = Some("io.github.wmdanor.keepasswm".to_owned());
    input.expected_target.installed_android_version_code = Some(100);
    assert_eq!(
        err_code(verify_metadata(&input)),
        VerifyError::TargetMetadataMismatch
    );

    // Android versionCode equal while monotonic_build/version increased -> VersionInconsistency
    let mut input = base_input(&fixtures);
    input.expected_target = TargetExpectation {
        target_path: "stable/keepasswm-android/1.17.0-wm.12/KeePassWM-1.17.0-wm.12.apk".to_owned(),
        repo: "keepasswm-android".to_owned(),
        platform: "android-arm64".to_owned(),
        artifact_kind: "apk".to_owned(),
        installed_version: "1.17.0-wm.11".to_owned(),
        installed_monotonic_build: MonotonicBuild::new(41).unwrap(),
        allow_same_version: false,
        android_package_id: Some("io.github.wmdanor.keepasswm".to_owned()),
        installed_android_version_code: Some(117_012),
    };
    assert_eq!(
        err_code(verify_metadata(&input)),
        VerifyError::VersionInconsistency
    );

    // Cached root with v1 genesis digest mismatch -> InvalidInput with next_state: None
    let mut input = base_input(&fixtures);
    input.cached_state = Some(ChannelState {
        genesis_sha256: input.embedded_genesis_sha256,
        root_json: fixtures.get("preview_root_v1").unwrap().clone(),
        timestamp_json: None,
        snapshot_json: None,
        targets_json: None,
    });
    let err = verify_metadata(&input).unwrap_err();
    assert_eq!(err.error, VerifyError::InvalidInput);
    assert!(err.next_state.is_none());

    // Empty repo / platform / artifact_kind each fail independently
    for field in ["repo", "platform", "artifact_kind"] {
        let mut input = base_input(&fixtures);
        match field {
            "repo" => input.expected_target.repo.clear(),
            "platform" => input.expected_target.platform.clear(),
            _ => input.expected_target.artifact_kind.clear(),
        }
        assert_eq!(err_code(verify_metadata(&input)), VerifyError::InvalidInput);
    }

    // Android empty package_id or zero installed_android_version_code fail independently
    for (pkg, code) in [("", 1_u64), ("io.github.wmdanor.keepasswm", 0_u64)] {
        let mut input = base_input(&fixtures);
        input.expected_target = TargetExpectation {
            target_path: "stable/keepasswm-android/1.17.0-wm.12/KeePassWM-1.17.0-wm.12.apk"
                .to_owned(),
            repo: "keepasswm-android".to_owned(),
            platform: "android-arm64".to_owned(),
            artifact_kind: "apk".to_owned(),
            installed_version: "1.17.0-wm.11".to_owned(),
            installed_monotonic_build: MonotonicBuild::new(41).unwrap(),
            allow_same_version: false,
            android_package_id: Some(pkg.to_owned()),
            installed_android_version_code: Some(code),
        };
        assert_eq!(err_code(verify_metadata(&input)), VerifyError::InvalidInput);
    }

    // installed_version == min_updater_version ("2.8.0-wm.10") MUST verify (not ManualUpdateRequired)
    let mut input = base_input(&fixtures);
    input.expected_target.installed_version = "2.8.0-wm.10".to_owned();
    input.expected_target.installed_monotonic_build = MonotonicBuild::new(40).unwrap();
    let out = verify_metadata(&input).unwrap();
    assert!(matches!(out.status, VerifyStatus::Verified(_)));
}

#[test]
fn verifies_exact_bounds_bootstrap_tie_and_cache_mismatch_fallbacks() {
    let fixtures = load_fixtures();

    // Exact MAX_ROOT_ROTATIONS (32) passes the rotation cap and hits RootVersionGap on element 1
    let mut input = base_input(&fixtures);
    let r2 = fixtures.get("stable_root_v2_same_keys").unwrap().clone();
    input.fetched_root_updates = vec![r2.clone(); MAX_ROOT_ROTATIONS];
    assert_eq!(
        err_code(verify_metadata(&input)),
        VerifyError::RootVersionGap
    );
    assert_eq!(
        verify_root_chain(&VerifyRootChainInput {
            now_utc: UnixSeconds::new(1_800_000_000),
            expected_genesis_sha256: input.embedded_genesis_sha256,
            genesis_root_json: input.embedded_root_json.clone(),
            root_updates: vec![r2; MAX_ROOT_ROTATIONS],
        }),
        Err(VerifyError::RootVersionGap)
    );

    // Exact MAX_SNAPSHOT_BYTES and MAX_TARGETS_BYTES pass size check and hit LengthMismatch
    let mut input = base_input(&fixtures);
    input.fetched_snapshot_json = Some(" ".repeat(MAX_SNAPSHOT_BYTES));
    assert_eq!(
        err_code(verify_metadata(&input)),
        VerifyError::SnapshotLengthMismatch
    );
    let mut input = base_input(&fixtures);
    input.fetched_targets_json = Some(" ".repeat(MAX_TARGETS_BYTES));
    assert_eq!(
        err_code(verify_metadata(&input)),
        VerifyError::TargetsLengthMismatch
    );

    // bootstrap_root_state keeps cached_root when embedded_root.version == cached_root.version
    let mut input = base_input(&fixtures);
    input.embedded_root_json = fixtures.get("stable_root_v2_ops_rotated").unwrap().clone();
    input.cached_state = Some(ChannelState {
        genesis_sha256: input.embedded_genesis_sha256,
        root_json: fixtures.get("stable_root_v2_same_keys").unwrap().clone(),
        timestamp_json: None,
        snapshot_json: None,
        targets_json: None,
    });
    assert!(verify_metadata(&input).is_ok());

    // cached_ts = None, cached_snap = v2: timestamp pointing to snap v1 (<) rejects, v2 (==) accepts, v3 (>) passes ts step
    let mut input = base_input(&fixtures);
    input.cached_state = Some(ChannelState {
        genesis_sha256: input.embedded_genesis_sha256,
        root_json: fixtures.get("stable_root_v1").unwrap().clone(),
        timestamp_json: None,
        snapshot_json: Some(fixtures.get("stable_snapshot_v2").unwrap().clone()),
        targets_json: None,
    });
    assert_eq!(
        err_code(verify_metadata(&input)),
        VerifyError::SnapshotRollback
    );

    input.fetched_timestamp_json = fixtures.get("stable_timestamp_v2").unwrap().clone();
    input.fetched_snapshot_json = None;
    input.fetched_targets_json = Some(fixtures.get("stable_targets_v2").unwrap().clone());
    assert!(verify_metadata(&input).is_ok());

    input.fetched_timestamp_json = fixtures
        .get("stable_timestamp_v3_tgt_rollback")
        .unwrap()
        .clone();
    input.fetched_snapshot_json = Some(
        fixtures
            .get("stable_snapshot_v3_tgt_rollback")
            .unwrap()
            .clone(),
    );
    assert_eq!(
        err_code(verify_metadata(&input)),
        VerifyError::TargetsRollback
    );

    // Cached snapshot with same version v1 & same targets version v1 but different bytes falls back to fetched snapshot
    let mut input = base_input(&fixtures);
    input.cached_state = Some(ChannelState {
        genesis_sha256: input.embedded_genesis_sha256,
        root_json: fixtures.get("stable_root_v1").unwrap().clone(),
        timestamp_json: None,
        snapshot_json: Some(
            fixtures
                .get("stable_snapshot_v1_pointing_exp_tgt")
                .unwrap()
                .clone(),
        ),
        targets_json: None,
    });
    assert!(verify_metadata(&input).is_ok());

    // Cached targets with same length as expected but altered hash falls back to fetched targets
    let mut bad_cached_tgt = fixtures
        .get("stable_targets_v1")
        .unwrap()
        .clone()
        .into_bytes();
    let last = bad_cached_tgt.len() - 1;
    bad_cached_tgt[last] = b' ';
    let mut input = base_input(&fixtures);
    input.cached_state = Some(ChannelState {
        genesis_sha256: input.embedded_genesis_sha256,
        root_json: fixtures.get("stable_root_v1").unwrap().clone(),
        timestamp_json: None,
        snapshot_json: None,
        targets_json: Some(String::from_utf8(bad_cached_tgt).unwrap()),
    });
    assert!(verify_metadata(&input).is_ok());
}

#[test]
fn verifies_timestamp_only_cached_snapshot_version_floor() {
    let fixtures = load_fixtures();

    // cached_ts only (no cached_snap): new_ts v3 -> snap v1 vs cached_ts v2 -> snap v2 MUST reject (<)
    let mut input = base_input(&fixtures);
    input.cached_state = Some(ChannelState {
        genesis_sha256: input.embedded_genesis_sha256,
        root_json: fixtures.get("stable_root_v1").unwrap().clone(),
        timestamp_json: Some(fixtures.get("stable_timestamp_v2").unwrap().clone()),
        snapshot_json: None,
        targets_json: None,
    });
    input.fetched_timestamp_json = fixtures
        .get("stable_timestamp_v3_snap_rollback")
        .unwrap()
        .clone();
    let err = verify_metadata(&input).unwrap_err();
    assert_eq!(err.error, VerifyError::SnapshotRollback);
    assert!(err.next_state.is_none());

    // cached_ts only (no cached_snap): new_ts v3 -> snap v1 vs cached_ts v1 -> snap v1 MUST accept (==)
    input.cached_state = Some(ChannelState {
        genesis_sha256: input.embedded_genesis_sha256,
        root_json: fixtures.get("stable_root_v1").unwrap().clone(),
        timestamp_json: Some(fixtures.get("stable_timestamp_v1").unwrap().clone()),
        snapshot_json: None,
        targets_json: None,
    });
    assert!(verify_metadata(&input).is_ok());
}

#[test]
fn l1_rejects_omitted_android_expectations_on_real_android_apk_target() {
    let fixtures = load_fixtures();
    let mut input = base_input(&fixtures);
    input.expected_target = TargetExpectation {
        target_path: "stable/keepasswm-android/1.17.0-wm.12/KeePassWM-1.17.0-wm.12.apk".to_owned(),
        repo: "keepasswm-android".to_owned(),
        platform: "android-arm64".to_owned(),
        artifact_kind: "apk".to_owned(),
        installed_version: "1.17.0-wm.11".to_owned(),
        installed_monotonic_build: MonotonicBuild::new(41).unwrap(),
        allow_same_version: false,
        android_package_id: None,
        installed_android_version_code: None,
    };
    assert_eq!(
        err_code(verify_metadata(&input)),
        VerifyError::TargetMetadataMismatch
    );
}

#[test]
fn m1_preserves_step1_and_step2_persist_points_and_blocks_revoked_key_replay() {
    let fixtures = load_fixtures();
    let root_v1 = fixtures.get("stable_root_v1").unwrap().clone();
    let root_v2_ops = fixtures.get("stable_root_v2_ops_rotated").unwrap().clone();
    let ts_v1 = fixtures.get("stable_timestamp_v1").unwrap().clone();
    let snap_v1 = fixtures.get("stable_snapshot_v1").unwrap().clone();
    let tgt_v1 = fixtures.get("stable_targets_v1").unwrap().clone();
    let genesis = Sha256Hex::digest_bytes(root_v1.as_bytes());
    let cached_v1 = ChannelState {
        genesis_sha256: genesis,
        root_json: root_v1.clone(),
        timestamp_json: Some(ts_v1.clone()),
        snapshot_json: Some(snap_v1),
        targets_json: Some(tgt_v1),
    };

    // 1. Step 1 fresh install persist point (cached_state: None) survives Step 3 error
    let mut input = base_input(&fixtures);
    input.fetched_timestamp_json = "{bad".to_owned();
    let err = verify_metadata(&input).unwrap_err();
    assert_eq!(err.error, VerifyError::MalformedJson);
    assert_eq!(
        err.next_state.as_deref(),
        Some(&ChannelState {
            genesis_sha256: genesis,
            root_json: root_v1.clone(),
            timestamp_json: None,
            snapshot_json: None,
            targets_json: None,
        })
    );

    // 2. Step 1 Subcase C2 genesis wipe persist point survives Step 3 error
    let mut input = base_input(&fixtures);
    let preview_root = fixtures.get("preview_root_v1").unwrap().clone();
    input.cached_state = Some(ChannelState {
        genesis_sha256: Sha256Hex::digest_bytes(preview_root.as_bytes()),
        root_json: preview_root,
        timestamp_json: Some(fixtures.get("preview_timestamp_v1").unwrap().clone()),
        snapshot_json: None,
        targets_json: None,
    });
    input.fetched_timestamp_json = "{bad".to_owned();
    let err = verify_metadata(&input).unwrap_err();
    assert_eq!(err.error, VerifyError::MalformedJson);
    assert_eq!(
        err.next_state.as_deref(),
        Some(&ChannelState {
            genesis_sha256: genesis,
            root_json: root_v1,
            timestamp_json: None,
            snapshot_json: None,
            targets_json: None,
        })
    );

    // 3. Step 1 embedded newer root persist point (with atomic ops cache clear) survives Step 3 error
    let mut input = base_input(&fixtures);
    input.embedded_root_json = root_v2_ops.clone();
    input.cached_state = Some(cached_v1.clone());
    input.fetched_timestamp_json = ts_v1;
    let err = verify_metadata(&input).unwrap_err();
    assert_eq!(err.error, VerifyError::InsufficientRoleThreshold);
    assert_eq!(
        err.next_state.as_deref(),
        Some(&ChannelState {
            genesis_sha256: genesis,
            root_json: root_v2_ops.clone(),
            timestamp_json: None,
            snapshot_json: None,
            targets_json: None,
        })
    );

    // 4. Step 2 root rotation persist point survives Step 3 failure AND blocks revoked-key replay
    let mut input = base_input(&fixtures);
    input.cached_state = Some(cached_v1);
    input.fetched_root_updates = vec![root_v2_ops.clone()];
    input.fetched_timestamp_json = "{junk".to_owned();
    let err = verify_metadata(&input).unwrap_err();
    assert_eq!(err.error, VerifyError::MalformedJson);
    let persisted_root_v2 = *err
        .next_state
        .expect("root v2 MUST be persisted on Step 3 error");
    assert_eq!(
        persisted_root_v2,
        ChannelState {
            genesis_sha256: genesis,
            root_json: root_v2_ops,
            timestamp_json: None,
            snapshot_json: None,
            targets_json: None,
        }
    );

    // Attacker hides 2.root.json and serves *_ff signed by revoked v1 keys -> REJECTED!
    let mut replay = base_input(&fixtures);
    replay.cached_state = Some(persisted_root_v2);
    replay.fetched_root_updates = Vec::new();
    replay.fetched_timestamp_json = fixtures.get("stable_timestamp_ff").unwrap().clone();
    replay.fetched_snapshot_json = Some(fixtures.get("stable_snapshot_ff").unwrap().clone());
    replay.fetched_targets_json = Some(fixtures.get("stable_targets_ff").unwrap().clone());
    let replay_err = verify_metadata(&replay).unwrap_err();
    assert_eq!(replay_err.error, VerifyError::InsufficientRoleThreshold);
    assert!(replay_err.next_state.is_none());
}

#[test]
fn m1_preserves_step3_to_step5_persist_points_and_up_to_date_root_rotation() {
    let fixtures = load_fixtures();
    let root_v1 = fixtures.get("stable_root_v1").unwrap().clone();
    let ts_v1 = fixtures.get("stable_timestamp_v1").unwrap().clone();
    let snap_v1 = fixtures.get("stable_snapshot_v1").unwrap().clone();
    let tgt_v1 = fixtures.get("stable_targets_v1").unwrap().clone();
    let ts_v2 = fixtures.get("stable_timestamp_v2").unwrap().clone();
    let snap_v2 = fixtures.get("stable_snapshot_v2").unwrap().clone();
    let tgt_v2 = fixtures.get("stable_targets_v2").unwrap().clone();
    let genesis = Sha256Hex::digest_bytes(root_v1.as_bytes());
    let cached_v1 = ChannelState {
        genesis_sha256: genesis,
        root_json: root_v1.clone(),
        timestamp_json: Some(ts_v1.clone()),
        snapshot_json: Some(snap_v1.clone()),
        targets_json: Some(tgt_v1.clone()),
    };

    // 5. Step 3 new timestamp persist point survives Step 4 error
    let mut input = base_input(&fixtures);
    input.cached_state = Some(cached_v1.clone());
    input.fetched_timestamp_json = ts_v2.clone();
    input.fetched_snapshot_json = None;
    let err = verify_metadata(&input).unwrap_err();
    assert_eq!(err.error, VerifyError::SnapshotMetaMissing);
    assert_eq!(
        err.next_state.as_deref(),
        Some(&ChannelState {
            genesis_sha256: genesis,
            root_json: root_v1.clone(),
            timestamp_json: Some(ts_v2.clone()),
            snapshot_json: Some(snap_v1.clone()),
            targets_json: Some(tgt_v1.clone()),
        })
    );

    // 6. Step 4 new snapshot persist point survives Step 5 error
    let mut input = base_input(&fixtures);
    input.cached_state = Some(cached_v1.clone());
    input.fetched_timestamp_json = ts_v2.clone();
    input.fetched_snapshot_json = Some(snap_v2.clone());
    input.fetched_targets_json = None;
    let err = verify_metadata(&input).unwrap_err();
    assert_eq!(err.error, VerifyError::TargetsMetaMissing);
    assert_eq!(
        err.next_state.as_deref(),
        Some(&ChannelState {
            genesis_sha256: genesis,
            root_json: root_v1.clone(),
            timestamp_json: Some(ts_v2.clone()),
            snapshot_json: Some(snap_v2.clone()),
            targets_json: Some(tgt_v1),
        })
    );

    // 7. Step 5 new targets persist point survives Step 6 downgrade error
    let mut input = base_input(&fixtures);
    input.cached_state = Some(cached_v1.clone());
    input.fetched_timestamp_json = ts_v2.clone();
    input.fetched_snapshot_json = Some(snap_v2.clone());
    input.fetched_targets_json = Some(tgt_v2.clone());
    input.expected_target.installed_version = "2.8.0-wm.13".to_owned();
    input.expected_target.installed_monotonic_build = MonotonicBuild::new(43).unwrap();
    let err = verify_metadata(&input).unwrap_err();
    assert_eq!(err.error, VerifyError::VersionDowngrade);
    assert_eq!(
        err.next_state.as_deref(),
        Some(&ChannelState {
            genesis_sha256: genesis,
            root_json: root_v1,
            timestamp_json: Some(ts_v2),
            snapshot_json: Some(snap_v2),
            targets_json: Some(tgt_v2),
        })
    );

    // 8. When cached state is ALREADY up to date and Step 6 fails, next_state is None
    let mut input = base_input(&fixtures);
    input.cached_state = Some(cached_v1);
    input.fetched_timestamp_json = ts_v1;
    input.fetched_snapshot_json = None;
    input.fetched_targets_json = None;
    input.expected_target.installed_version = "2.8.0-wm.13".to_owned();
    input.expected_target.installed_monotonic_build = MonotonicBuild::new(43).unwrap();
    let err = verify_metadata(&input).unwrap_err();
    assert_eq!(err.error, VerifyError::VersionDowngrade);
    assert!(err.next_state.is_none());
}

#[test]
fn m1_up_to_date_root_rotation_persists_state_and_blocks_revoked_key_replay() {
    let fixtures = load_fixtures();
    let root_v1 = fixtures.get("stable_root_v1").unwrap().clone();
    let root_v2_ops = fixtures.get("stable_root_v2_ops_rotated").unwrap().clone();
    let genesis = Sha256Hex::digest_bytes(root_v1.as_bytes());
    let cached_v1 = ChannelState {
        genesis_sha256: genesis,
        root_json: root_v1,
        timestamp_json: Some(fixtures.get("stable_timestamp_v1").unwrap().clone()),
        snapshot_json: Some(fixtures.get("stable_snapshot_v1").unwrap().clone()),
        targets_json: Some(fixtures.get("stable_targets_v1").unwrap().clone()),
    };

    let mut up_to_date = base_input(&fixtures);
    up_to_date.cached_state = Some(cached_v1);
    up_to_date.fetched_root_updates = vec![root_v2_ops.clone()];
    up_to_date.fetched_timestamp_json = fixtures.get("stable_timestamp_recovery").unwrap().clone();
    up_to_date.fetched_snapshot_json =
        Some(fixtures.get("stable_snapshot_recovery").unwrap().clone());
    up_to_date.fetched_targets_json =
        Some(fixtures.get("stable_targets_recovery").unwrap().clone());
    up_to_date.expected_target.installed_version = "2.8.0-wm.12".to_owned();
    up_to_date.expected_target.installed_monotonic_build = MonotonicBuild::new(42).unwrap();
    let out = verify_metadata(&up_to_date).unwrap();
    assert_eq!(
        out.status,
        VerifyStatus::UpToDate {
            version: "2.8.0-wm.12".to_owned(),
            monotonic_build: MonotonicBuild::new(42).unwrap(),
        }
    );
    assert_eq!(out.root_version.get(), 2);
    assert_eq!(out.next_state.root_json, root_v2_ops);

    let mut attack = base_input(&fixtures);
    attack.cached_state = Some(out.next_state);
    attack.fetched_root_updates = Vec::new();
    attack.fetched_timestamp_json = fixtures.get("stable_timestamp_ff").unwrap().clone();
    attack.fetched_snapshot_json = Some(fixtures.get("stable_snapshot_ff").unwrap().clone());
    attack.fetched_targets_json = Some(fixtures.get("stable_targets_ff").unwrap().clone());
    assert_eq!(
        err_code(verify_metadata(&attack)),
        VerifyError::InsufficientRoleThreshold
    );
}

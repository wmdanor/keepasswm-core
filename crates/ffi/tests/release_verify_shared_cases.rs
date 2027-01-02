//! End-to-end C ABI (`kpwm_core_call`) verification against the shared `cases/release_verify/`
//! test vectors.
//!
//! Gated under `#[cfg(not(miri))]` because running dozens of pure-Rust FIPS 205
//! `SLH-DSA-SHAKE-256s` verifications under the Miri interpreter would exceed CI's timeout;
//! Miri exercises the `release_verify.*` FFI boundary, `verify_artifact`, and error paths in
//! `crates/ffi/src/lib.rs`.
#![cfg(not(miri))]
#![deny(unsafe_code)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::ptr;

use keepasswm_core::{KPWM_STATUS_OK, kpwm_core_call, kpwm_core_free};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Debug, Deserialize)]
struct TufPqCaseFile {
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
    expected_outcome: String,
    expected_error: Option<String>,
    expected_root_version: Option<u64>,
    expected_timestamp_version: Option<u64>,
    expected_snapshot_version: Option<u64>,
    expected_targets_version: Option<u64>,
    expected_min_updater_version: Option<String>,
    expected_persisted_state: Option<CachedStateRef>,
}

fn expected_state_json(fixtures: &BTreeMap<String, String>, cs: &CachedStateRef) -> Value {
    json!({
        "genesis_sha256": cs.genesis_sha256,
        "root_json": fixture(fixtures, &cs.root_fixture),
        "timestamp_json": cs.timestamp_fixture.as_ref().map(|k| fixture(fixtures, k)),
        "snapshot_json": cs.snapshot_fixture.as_ref().map(|k| fixture(fixtures, k)),
        "targets_json": cs.targets_fixture.as_ref().map(|k| fixture(fixtures, k)),
    })
}

#[allow(
    unsafe_code,
    clippy::unwrap_used,
    reason = "Integration test directly invokes the exported C ABI entry points"
)]
fn ffi_call(request: &Value) -> Value {
    let req_bytes = request.to_string();
    let mut out_ptr: *mut u8 = ptr::null_mut();
    let mut out_len: usize = 0;

    // SAFETY: `req_bytes` and out-parameter stack locals are valid and aligned for this call.
    let status = unsafe {
        kpwm_core_call(
            req_bytes.as_ptr(),
            req_bytes.len(),
            &raw mut out_ptr,
            &raw mut out_len,
        )
    };
    assert_eq!(status, KPWM_STATUS_OK);
    assert!(!out_ptr.is_null());
    assert!(out_len > 0);

    // SAFETY: `(out_ptr, out_len)` was returned by `kpwm_core_call` and is freed once below.
    let slice = unsafe { std::slice::from_raw_parts(out_ptr, out_len) }.to_vec();
    // SAFETY: Freeing the exact `(out_ptr, out_len)` returned above.
    assert_eq!(unsafe { kpwm_core_free(out_ptr, out_len) }, KPWM_STATUS_OK);

    serde_json::from_slice(&slice).unwrap()
}

fn fixture<'a>(map: &'a BTreeMap<String, String>, key: &str) -> &'a str {
    map.get(key).map_or("", String::as_str)
}

#[test]
fn ffi_passes_all_shared_root_chain_vectors() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../cases/release_verify/03_tuf_pq_vectors.json");
    let raw = std::fs::read_to_string(path).unwrap();
    let file: TufPqCaseFile = serde_json::from_str(&raw).unwrap();

    for vec in &file.root_chain_vectors {
        let req = json!({
            "op": "release_verify.verify_root_chain",
            "rules": 1,
            "input": {
                "now_utc": vec.now_utc.to_string(),
                "expected_genesis_sha256": vec.expected_genesis_sha256,
                "genesis_root_json": fixture(&file.fixtures, &vec.genesis_fixture),
                "root_updates": vec.update_fixtures.iter().map(|k| fixture(&file.fixtures, k)).collect::<Vec<_>>(),
            }
        });
        let resp = ffi_call(&req);
        assert_eq!(resp["op"], "release_verify.verify_root_chain");
        assert_eq!(resp["rules"], 1);
        if vec.expected_ok {
            assert_eq!(resp["output"]["ok"], true, "chain {}", vec.id);
            assert_eq!(
                resp["output"]["final_version"],
                vec.expected_final_version.unwrap().to_string(),
                "chain {}",
                vec.id
            );
        } else {
            assert_eq!(resp["output"]["ok"], false, "chain {}", vec.id);
            assert_eq!(
                resp["output"]["error"].as_str(),
                vec.expected_error.as_deref(),
                "chain {}",
                vec.id
            );
        }
    }
}

#[allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "Test assertion helper verifying FFI JSON responses against shared vectors"
)]
fn assert_ffi_metadata_outcome(
    fixtures: &BTreeMap<String, String>,
    vec: &MetadataVector,
    resp: &Value,
) {
    assert_eq!(resp["op"], "release_verify.verify_metadata");
    assert_eq!(resp["rules"], 1);
    let out = &resp["output"];
    match vec.expected_outcome.as_str() {
        "verified" => {
            assert_eq!(out["ok"], true, "vector {}", vec.id);
            assert_eq!(out["status"], "verified", "vector {}", vec.id);
            assert!(out["target"].is_object());
            assert!(out["up_to_date"].is_null());
            assert!(out["manual_update"].is_null());
            assert_eq!(
                out["root_version"],
                vec.expected_root_version.unwrap().to_string()
            );
            assert_eq!(
                out["timestamp_version"],
                vec.expected_timestamp_version.unwrap().to_string()
            );
            assert_eq!(
                out["snapshot_version"],
                vec.expected_snapshot_version.unwrap().to_string()
            );
            assert_eq!(
                out["targets_version"],
                vec.expected_targets_version.unwrap().to_string()
            );
            if let Some(exp_state) = &vec.expected_persisted_state {
                assert_eq!(out["next_state"], expected_state_json(fixtures, exp_state));
            }
        }
        "up_to_date" => {
            assert_eq!(out["ok"], true, "vector {}", vec.id);
            assert_eq!(out["status"], "up_to_date", "vector {}", vec.id);
            assert!(out["target"].is_null());
            assert!(out["manual_update"].is_null());
            assert_eq!(
                out["up_to_date"],
                json!({
                    "version": vec.expected_target.installed_version,
                    "monotonic_build": vec.expected_target.installed_monotonic_build.to_string(),
                })
            );
            assert_eq!(
                out["root_version"],
                vec.expected_root_version.unwrap().to_string()
            );
            if let Some(exp_state) = &vec.expected_persisted_state {
                assert_eq!(out["next_state"], expected_state_json(fixtures, exp_state));
            }
        }
        "manual_update_required" => {
            assert_eq!(out["ok"], true, "vector {}", vec.id);
            assert_eq!(out["status"], "manual_update_required", "vector {}", vec.id);
            assert!(out["target"].is_null());
            assert!(out["up_to_date"].is_null());
            assert_eq!(
                out["manual_update"]["min_updater_version"].as_str(),
                vec.expected_min_updater_version.as_deref()
            );
        }
        "error" => {
            assert_eq!(out["ok"], false, "vector {}", vec.id);
            assert_eq!(
                out["error"].as_str(),
                vec.expected_error.as_deref(),
                "vector {}",
                vec.id
            );
            let expected_next = vec
                .expected_persisted_state
                .as_ref()
                .map_or(Value::Null, |cs| expected_state_json(fixtures, cs));
            assert_eq!(
                out["next_state"], expected_next,
                "vector {} FFI persisted error next_state mismatch",
                vec.id
            );
        }
        other => panic!("unexpected expected_outcome {other}"),
    }
}

#[test]
fn ffi_passes_all_shared_metadata_vectors() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../cases/release_verify/03_tuf_pq_vectors.json");
    let raw = std::fs::read_to_string(path).unwrap();
    let file: TufPqCaseFile = serde_json::from_str(&raw).unwrap();

    for vec in &file.metadata_vectors {
        let cached_state = vec
            .cached_state
            .as_ref()
            .map(|cs| expected_state_json(&file.fixtures, cs));

        let req = json!({
            "op": "release_verify.verify_metadata",
            "rules": 1,
            "input": {
                "now_utc": vec.now_utc.to_string(),
                "channel": vec.channel,
                "embedded_genesis_sha256": vec.embedded_genesis_sha256,
                "embedded_root_json": fixture(&file.fixtures, &vec.embedded_root_fixture),
                "cached_state": cached_state,
                "fetched_root_updates": vec.fetched_root_update_fixtures.iter().map(|k| fixture(&file.fixtures, k)).collect::<Vec<_>>(),
                "fetched_timestamp_json": fixture(&file.fixtures, &vec.fetched_timestamp_fixture),
                "fetched_snapshot_json": vec.fetched_snapshot_fixture.as_ref().map(|k| fixture(&file.fixtures, k)),
                "fetched_targets_json": vec.fetched_targets_fixture.as_ref().map(|k| fixture(&file.fixtures, k)),
                "expected_target": {
                    "target_path": vec.expected_target.target_path,
                    "repo": vec.expected_target.repo,
                    "platform": vec.expected_target.platform,
                    "artifact_kind": vec.expected_target.artifact_kind,
                    "installed_version": vec.expected_target.installed_version,
                    "installed_monotonic_build": vec.expected_target.installed_monotonic_build.to_string(),
                    "allow_same_version": vec.expected_target.allow_same_version,
                    "android_package_id": vec.expected_target.android_package_id,
                    "installed_android_version_code": vec.expected_target.installed_android_version_code.map(|c| c.to_string()),
                }
            }
        });

        let resp = ffi_call(&req);
        assert_ffi_metadata_outcome(&file.fixtures, vec, &resp);
    }
}

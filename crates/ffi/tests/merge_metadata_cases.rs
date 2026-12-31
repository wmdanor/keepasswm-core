#[cfg(test)]
#[allow(
    unsafe_code,
    reason = "Integration tests exercise kpwm_core_call, kpwm_core_version, and kpwm_core_free over shared JSON cases"
)]
mod tests {
    use std::ptr;

    use keepasswm_core::{
        KPWM_STATUS_BAD_INPUT, KPWM_STATUS_OK, KPWM_STATUS_UNKNOWN_OP, kpwm_core_call,
        kpwm_core_free, kpwm_core_version,
    };
    use serde_json::{Value, json};

    fn call_json(request_json: &str) -> (i32, Option<Value>) {
        let mut out_ptr: *mut u8 = ptr::dangling_mut();
        let mut out_len: usize = 99;
        // SAFETY: `request_json` bytes and out-parameter stack locals are valid for this call.
        let status = unsafe {
            kpwm_core_call(
                request_json.as_ptr(),
                request_json.len(),
                &raw mut out_ptr,
                &raw mut out_len,
            )
        };
        if status != KPWM_STATUS_OK {
            assert!(out_ptr.is_null(), "error status must zero out_ptr");
            assert_eq!(out_len, 0, "error status must zero out_len");
            return (status, None);
        }
        assert!(!out_ptr.is_null());
        assert!(out_len > 0);
        // SAFETY: `kpwm_core_call` returned `KPWM_STATUS_OK`, so `(out_ptr, out_len)` is valid.
        let bytes = unsafe { std::slice::from_raw_parts(out_ptr, out_len) }.to_vec();
        // SAFETY: `(out_ptr, out_len)` was allocated by `kpwm_core_call` and is freed once here.
        assert_eq!(unsafe { kpwm_core_free(out_ptr, out_len) }, KPWM_STATUS_OK);
        let text = String::from_utf8(bytes).expect("FFI response must be valid UTF-8");
        let parsed: Value = serde_json::from_str(&text).expect("FFI response must be valid JSON");
        (status, Some(parsed))
    }

    fn run_metadata_value(case: &Value) {
        let case_id = case["id"].as_str().expect("case id");
        let req = json!({
            "op": "merge.plan_metadata",
            "rules": 1,
            "input": case["input"],
        })
        .to_string();
        let (status, resp) = call_json(&req);
        assert_eq!(status, KPWM_STATUS_OK, "{case_id}: expected OK via FFI");
        let resp = resp.expect("response body");
        assert_eq!(resp["op"], "merge.plan_metadata", "{case_id}");
        assert_eq!(resp["rules"], 1, "{case_id}");
        assert_eq!(
            resp["output"], case["expected"],
            "{case_id}: FFI JSON output mismatch"
        );
    }

    fn run_bad_input_value(case: &Value) {
        let case_id = case["id"].as_str().expect("case id");
        assert_eq!(case["expected_status"], "BAD_INPUT", "{case_id}");
        let req = serde_json::to_string(&case["request"]).expect("serialize request");
        let (status, resp) = call_json(&req);
        assert_eq!(
            status, KPWM_STATUS_BAD_INPUT,
            "{case_id}: expected BAD_INPUT via FFI"
        );
        assert!(resp.is_none(), "{case_id}");
    }

    #[test]
    fn version_advertises_merge_plan_metadata_v1() {
        let mut out_ptr: *mut u8 = ptr::null_mut();
        let mut out_len: usize = 0;
        // SAFETY: `out_ptr` and `out_len` are valid, aligned, non-overlapping stack locals.
        let status = unsafe { kpwm_core_version(&raw mut out_ptr, &raw mut out_len) };
        assert_eq!(status, KPWM_STATUS_OK);
        // SAFETY: `(out_ptr, out_len)` was returned by `kpwm_core_version`.
        let bytes = unsafe { std::slice::from_raw_parts(out_ptr, out_len) }.to_vec();
        // SAFETY: `(out_ptr, out_len)` is freed exactly once here.
        assert_eq!(unsafe { kpwm_core_free(out_ptr, out_len) }, KPWM_STATUS_OK);
        let parsed: Value = serde_json::from_slice(&bytes).expect("valid version json");
        let ops = parsed["operations"].as_array().expect("operations array");
        assert!(
            ops.iter()
                .any(|entry| entry["op"] == "merge.plan_metadata" && entry["rules"] == json!([1]))
        );
    }

    #[test]
    fn embedded_metadata_cases_round_trip_including_under_miri() {
        let case_02: Value = serde_json::from_str(include_str!(
            "../../../cases/merge_metadata/02_custom_data_concurrent_add_and_delete.json"
        ))
        .expect("case 02 json");
        run_metadata_value(&case_02);

        let case_06: Value = serde_json::from_str(include_str!(
            "../../../cases/merge_metadata/06_custom_icons_merge_and_deletions.json"
        ))
        .expect("case 06 json");
        run_metadata_value(&case_06);

        let case_14: Value = serde_json::from_str(include_str!(
            "../../../cases/merge_metadata/14_bad_input_same_side_live_and_deleted_custom_data.json"
        ))
        .expect("case 14 json");
        run_bad_input_value(&case_14);
    }

    #[test]
    fn rejects_unsupported_rules_arrays_duplicate_keys_and_omitted_nullable_fields() {
        let d1 = "1".repeat(64);
        let t0 = 1_766_700_000_i64;
        let same_scalar = json!({
            "local": { "time": t0, "value_digest": d1 },
            "remote": { "time": t0, "value_digest": d1 },
        });
        let valid_input = json!({
            "custom_data": { "entries": [], "deleted_local": [], "deleted_remote": [] },
            "custom_icons": { "items": [], "deleted_local": [], "deleted_remote": [] },
            "groups": { "items": [], "deleted_local": [], "deleted_remote": [] },
            "master_key": { "keys_differ": false, "local_changed": t0, "remote_changed": t0 },
            "fields": {
                "name": same_scalar,
                "description": same_scalar,
                "default_user_name": same_scalar,
                "settings": same_scalar,
            }
        });

        for bad_rules in [0_u32, 2_u32] {
            let req = json!({
                "op": "merge.plan_metadata",
                "rules": bad_rules,
                "input": valid_input,
            })
            .to_string();
            let (status, resp) = call_json(&req);
            assert_eq!(status, KPWM_STATUS_UNKNOWN_OP);
            assert!(resp.is_none());
        }

        let bad_requests = [
            // Positional array instead of object for input
            r#"{"op":"merge.plan_metadata","rules":1,"input":[]}"#.to_owned(),
            // Positional array for nested custom_data
            format!(
                r#"{{"op":"merge.plan_metadata","rules":1,"input":{{"custom_data":[[],[],[]],"custom_icons":{{"items":[],"deleted_local":[],"deleted_remote":[]}},"groups":{{"items":[],"deleted_local":[],"deleted_remote":[]}},"master_key":{{"keys_differ":false,"local_changed":{t0},"remote_changed":{t0}}},"fields":{{"name":{same_scalar},"description":{same_scalar},"default_user_name":{same_scalar},"settings":{same_scalar}}}}}}}"#
            ),
            // Omitted nullable time field in custom_data item
            format!(
                r#"{{"op":"merge.plan_metadata","rules":1,"input":{{"custom_data":{{"entries":[{{"key_id":"{d1}","local":{{"value_digest":"{d1}"}},"remote":null}}],"deleted_local":[],"deleted_remote":[]}},"custom_icons":{{"items":[],"deleted_local":[],"deleted_remote":[]}},"groups":{{"items":[],"deleted_local":[],"deleted_remote":[]}},"master_key":{{"keys_differ":false,"local_changed":{t0},"remote_changed":{t0}}},"fields":{{"name":{same_scalar},"description":{same_scalar},"default_user_name":{same_scalar},"settings":{same_scalar}}}}}}}"#
            ),
            // Omitted nullable parent_id field in groups item
            format!(
                r#"{{"op":"merge.plan_metadata","rules":1,"input":{{"custom_data":{{"entries":[],"deleted_local":[],"deleted_remote":[]}},"custom_icons":{{"items":[],"deleted_local":[],"deleted_remote":[]}},"groups":{{"items":[{{"id":"{}","local":{{"time":{t0},"location_changed":{t0},"properties_digest":"{d1}","has_live_entries":false}},"remote":null}}],"deleted_local":[],"deleted_remote":[]}},"master_key":{{"keys_differ":false,"local_changed":{t0},"remote_changed":{t0}}},"fields":{{"name":{same_scalar},"description":{same_scalar},"default_user_name":{same_scalar},"settings":{same_scalar}}}}}}}"#,
                "1".repeat(32)
            ),
            // Duplicate JSON key in master_key
            format!(
                r#"{{"op":"merge.plan_metadata","rules":1,"input":{{"custom_data":{{"entries":[],"deleted_local":[],"deleted_remote":[]}},"custom_icons":{{"items":[],"deleted_local":[],"deleted_remote":[]}},"groups":{{"items":[],"deleted_local":[],"deleted_remote":[]}},"master_key":{{"keys_differ":false,"keys_differ":true,"local_changed":{t0},"remote_changed":{t0}}},"fields":{{"name":{same_scalar},"description":{same_scalar},"default_user_name":{same_scalar},"settings":{same_scalar}}}}}}}"#
            ),
        ];

        for req in &bad_requests {
            let (status, resp) = call_json(req);
            assert_eq!(status, KPWM_STATUS_BAD_INPUT, "expected BAD_INPUT: {req}");
            assert!(resp.is_none());
        }
    }

    #[cfg(not(miri))]
    #[test]
    fn all_shared_metadata_cases_round_trip_through_kpwm_core_call() {
        use std::fs;
        use std::path::{Path, PathBuf};

        let cases_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("cases")
            .join("merge_metadata");

        let mut paths: Vec<PathBuf> = fs::read_dir(&cases_dir)
            .expect("cases/merge_metadata directory")
            .map(|entry| entry.expect("dir entry").path())
            .filter(|path| {
                path.extension().and_then(|ext| ext.to_str()) == Some("json")
                    && path.file_name().and_then(|name| name.to_str()) != Some("digests.json")
            })
            .collect();
        paths.sort();

        let mut ran_merge = 0_usize;
        let mut ran_bad = 0_usize;

        for path in paths {
            let raw = fs::read_to_string(&path).expect("read case json");
            let case: Value = serde_json::from_str(&raw).expect("valid json");
            match case["kind"].as_str().expect("kind string") {
                "metadata_merge" => {
                    run_metadata_value(&case);
                    ran_merge = ran_merge.saturating_add(1);
                }
                "bad_input" => {
                    run_bad_input_value(&case);
                    ran_bad = ran_bad.saturating_add(1);
                }
                other => panic!("unexpected kind {other} in {}", path.display()),
            }
        }

        assert_eq!(ran_merge, 17);
        assert_eq!(ran_bad, 10);
    }
}

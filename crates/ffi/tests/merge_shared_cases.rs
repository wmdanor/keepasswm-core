#[cfg(test)]
#[allow(
    unsafe_code,
    reason = "Integration tests exercise kpwm_core_call and kpwm_core_free directly over shared JSON cases"
)]
mod tests {
    #[cfg(not(miri))]
    use std::collections::{BTreeMap, BTreeSet};
    use std::ptr;

    use keepasswm_core::{KPWM_STATUS_BAD_INPUT, KPWM_STATUS_OK, kpwm_core_call, kpwm_core_free};
    use serde_json::{Value, json};

    fn call_merge_plan(request_json: &str) -> (i32, Option<Value>) {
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

    fn strip_revision_content(rev: &Value) -> Value {
        json!({
            "time": rev["time"],
            "digest": rev["digest"],
            "size": rev["size"],
        })
    }

    fn strip_side_content(side: &Value) -> Value {
        if side.is_null() {
            return Value::Null;
        }
        let history: Vec<Value> = side["history"]
            .as_array()
            .expect("side.history array")
            .iter()
            .map(strip_revision_content)
            .collect();
        json!({
            "current": strip_revision_content(&side["current"]),
            "history": history,
        })
    }

    fn build_two_device_request(case_input: &Value) -> Value {
        let entries: Vec<Value> = case_input["entries"]
            .as_array()
            .expect("entries array")
            .iter()
            .map(|entry| {
                json!({
                    "id": entry["id"],
                    "local": strip_side_content(&entry["local"]),
                    "remote": strip_side_content(&entry["remote"]),
                })
            })
            .collect();
        json!({
            "op": "merge.plan",
            "rules": 1,
            "input": {
                "limits_local": case_input["limits_local"],
                "limits_remote": case_input["limits_remote"],
                "entries": entries,
                "deleted_local": case_input["deleted_local"],
                "deleted_remote": case_input["deleted_remote"],
            }
        })
    }

    fn run_two_device_value(case: &Value) {
        let case_id = case["id"].as_str().expect("case id");
        let req = build_two_device_request(&case["input"]).to_string();
        let (status, resp) = call_merge_plan(&req);
        assert_eq!(status, KPWM_STATUS_OK, "{case_id}: expected OK via FFI");
        let resp = resp.expect("response body");
        assert_eq!(resp["op"], "merge.plan", "{case_id}");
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
        let (status, resp) = call_merge_plan(&req);
        assert_eq!(
            status, KPWM_STATUS_BAD_INPUT,
            "{case_id}: expected BAD_INPUT via FFI"
        );
        assert!(resp.is_none(), "{case_id}");
    }

    #[cfg(not(miri))]
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct JsonDeviceDb {
        limits: Value,
        entries: BTreeMap<String, Value>,
        deleted: BTreeMap<String, i64>,
    }

    #[cfg(not(miri))]
    impl JsonDeviceDb {
        fn from_snapshot(snap: &Value) -> Self {
            let entries = snap["entries"]
                .as_array()
                .expect("snapshot entries")
                .iter()
                .map(|entry| {
                    let id = entry["id"].as_str().expect("entry id").to_owned();
                    let history: Vec<Value> = entry["history"]
                        .as_array()
                        .expect("entry history")
                        .iter()
                        .map(strip_revision_content)
                        .collect();
                    (
                        id,
                        json!({
                            "current": strip_revision_content(&entry["current"]),
                            "history": history,
                        }),
                    )
                })
                .collect();
            let deleted = snap["deleted"]
                .as_array()
                .expect("snapshot deleted")
                .iter()
                .map(|d| {
                    (
                        d["id"].as_str().expect("deleted id").to_owned(),
                        d["time"].as_i64().expect("deleted time"),
                    )
                })
                .collect();
            Self {
                limits: snap["limits"].clone(),
                entries,
                deleted,
            }
        }

        fn from_output(output: &Value) -> Self {
            let entries = output["entries"]
                .as_array()
                .expect("output entries")
                .iter()
                .map(|entry| {
                    let id = entry["id"].as_str().expect("entry id").to_owned();
                    let history: Vec<Value> = entry["history"]
                        .as_array()
                        .expect("output history")
                        .iter()
                        .map(strip_revision_content)
                        .collect();
                    (
                        id,
                        json!({
                            "current": strip_revision_content(&entry["current"]),
                            "history": history,
                        }),
                    )
                })
                .collect();
            let deleted = output["deleted"]
                .as_array()
                .expect("output deleted")
                .iter()
                .map(|d| {
                    (
                        d["id"].as_str().expect("deleted id").to_owned(),
                        d["time"].as_i64().expect("deleted time"),
                    )
                })
                .collect();
            Self {
                limits: output["effective_limits"].clone(),
                entries,
                deleted,
            }
        }

        fn from_expected_final(expected: &Value) -> Self {
            let entries = expected["entries"]
                .as_array()
                .expect("expected entries")
                .iter()
                .map(|entry| {
                    let id = entry["id"].as_str().expect("entry id").to_owned();
                    (
                        id,
                        json!({
                            "current": entry["current"],
                            "history": entry["history"],
                        }),
                    )
                })
                .collect();
            let deleted = expected["deleted"]
                .as_array()
                .expect("expected deleted")
                .iter()
                .map(|d| {
                    (
                        d["id"].as_str().expect("deleted id").to_owned(),
                        d["time"].as_i64().expect("deleted time"),
                    )
                })
                .collect();
            Self {
                limits: expected["effective_limits"].clone(),
                entries,
                deleted,
            }
        }

        fn build_request(local: &Self, remote: &Self) -> String {
            let mut live_ids: BTreeSet<&str> = BTreeSet::new();
            live_ids.extend(local.entries.keys().map(String::as_str));
            live_ids.extend(remote.entries.keys().map(String::as_str));

            let entries: Vec<Value> = live_ids
                .into_iter()
                .map(|id| {
                    json!({
                        "id": id,
                        "local": local.entries.get(id).cloned().unwrap_or(Value::Null),
                        "remote": remote.entries.get(id).cloned().unwrap_or(Value::Null),
                    })
                })
                .collect();
            let deleted_local: Vec<Value> = local
                .deleted
                .iter()
                .map(|(id, time)| json!({ "id": id, "time": time }))
                .collect();
            let deleted_remote: Vec<Value> = remote
                .deleted
                .iter()
                .map(|(id, time)| json!({ "id": id, "time": time }))
                .collect();

            json!({
                "op": "merge.plan",
                "rules": 1,
                "input": {
                    "limits_local": local.limits,
                    "limits_remote": remote.limits,
                    "entries": entries,
                    "deleted_local": deleted_local,
                    "deleted_remote": deleted_remote,
                }
            })
            .to_string()
        }
    }

    #[cfg(not(miri))]
    fn run_three_device_value(case: &Value) {
        let case_id = case["id"].as_str().expect("case id");
        let devices = case["devices"].as_object().expect("devices object");
        let orders = case["orders"].as_array().expect("orders array");

        for order in orders {
            let order_name = order["name"].as_str().expect("order name");
            let mut state: BTreeMap<String, JsonDeviceDb> = devices
                .iter()
                .map(|(name, snap)| (name.clone(), JsonDeviceDb::from_snapshot(snap)))
                .collect();

            for step in order["steps"].as_array().expect("steps array") {
                let left = step[0].as_str().expect("left device");
                let right = step[1].as_str().expect("right device");
                let req = JsonDeviceDb::build_request(&state[left], &state[right]);
                let (status, resp) = call_merge_plan(&req);
                assert_eq!(
                    status, KPWM_STATUS_OK,
                    "{case_id} ({order_name}): step [{left}, {right}] failed"
                );
                let merged = JsonDeviceDb::from_output(&resp.expect("resp")["output"]);
                state.insert(left.to_owned(), merged.clone());
                state.insert(right.to_owned(), merged);
            }

            let expected = JsonDeviceDb::from_expected_final(&order["expected_final"]);
            for (name, db) in &state {
                assert_eq!(
                    db, &expected,
                    "{case_id} ({order_name}): device {name} mismatch"
                );
            }
            for (l, r) in [("a", "b"), ("b", "c"), ("a", "c")] {
                let req = JsonDeviceDb::build_request(&state[l], &state[r]);
                let (status, resp) = call_merge_plan(&req);
                assert_eq!(status, KPWM_STATUS_OK);
                let out = &resp.expect("resp")["output"];
                assert_eq!(out["local_changed"], false, "{case_id} ({order_name})");
                assert_eq!(out["remote_changed"], false, "{case_id} ({order_name})");
            }
        }
    }

    /// Runs representative shared fixtures (Case 30 mixed live+deletions and Case 35 `MIN_TIME`
    /// clamp `BAD_INPUT`) under Miri without host filesystem syscalls.
    #[test]
    fn embedded_shared_cases_round_trip_cleanly_including_under_miri() {
        let case_30: Value = serde_json::from_str(include_str!(
            "../../../cases/merge/30_multi_entry_mixed_database.json"
        ))
        .expect("case 30 json");
        run_two_device_value(&case_30);

        let case_35: Value = serde_json::from_str(include_str!(
            "../../../cases/merge/35_bad_input_min_time_clamp.json"
        ))
        .expect("case 35 json");
        run_bad_input_value(&case_35);
    }

    #[cfg(not(miri))]
    #[test]
    fn all_shared_merge_cases_round_trip_through_kpwm_core_call() {
        use std::fs;
        use std::path::{Path, PathBuf};

        let cases_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("cases")
            .join("merge");

        let mut paths: Vec<PathBuf> = fs::read_dir(&cases_dir)
            .expect("cases/merge directory")
            .map(|entry| entry.expect("dir entry").path())
            .filter(|path| {
                path.extension().and_then(|ext| ext.to_str()) == Some("json")
                    && path.file_name().and_then(|name| name.to_str()) != Some("fingerprints.json")
            })
            .collect();
        paths.sort();

        let mut ran_two_device = 0_usize;
        let mut ran_three_device = 0_usize;
        let mut ran_bad_input = 0_usize;

        for path in paths {
            let raw = fs::read_to_string(&path).expect("read case json");
            let case: Value = serde_json::from_str(&raw).expect("valid json");
            match case["kind"].as_str().expect("kind string") {
                "two_device" => {
                    run_two_device_value(&case);
                    ran_two_device = ran_two_device.saturating_add(1);
                }
                "three_device" => {
                    run_three_device_value(&case);
                    ran_three_device = ran_three_device.saturating_add(1);
                }
                "bad_input" => {
                    run_bad_input_value(&case);
                    ran_bad_input = ran_bad_input.saturating_add(1);
                }
                other => panic!("unexpected kind {other} in {}", path.display()),
            }
        }

        assert_eq!(ran_two_device, 32);
        assert_eq!(ran_three_device, 2);
        assert_eq!(ran_bad_input, 1);
    }
}

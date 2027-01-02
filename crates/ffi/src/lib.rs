#![deny(unsafe_code)]

mod protocol;
mod release_verify;
mod sync;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;

use crate::protocol::Status;

/// C ABI status code indicating success.
pub const KPWM_STATUS_OK: i32 = Status::Ok.as_raw();
/// C ABI status code indicating invalid pointers, framing, UTF-8, JSON, or values.
pub const KPWM_STATUS_BAD_INPUT: i32 = Status::BadInput.as_raw();
/// C ABI status code indicating an unrecognized operation or unsupported rules version.
pub const KPWM_STATUS_UNKNOWN_OP: i32 = Status::UnknownOp.as_raw();
/// C ABI status code indicating an unexpected internal failure or caught panic.
pub const KPWM_STATUS_INTERNAL_ERROR: i32 = Status::InternalError.as_raw();

/// Execute a core operation with a UTF-8 JSON request and return a UTF-8 JSON response.
///
/// # Safety
/// - `input_ptr` must be valid for reads of `input_len` contiguous bytes for the duration
///   of this call (when `input_len` is within `1..=KPWM_MAX_INPUT_BYTES`).
/// - `out_ptr` and `out_len` must be valid, properly aligned, non-overlapping writable
///   pointers for the duration of this call.
/// - On `KPWM_STATUS_OK`, the caller owns `(*out_ptr, *out_len)` and must release it
///   exactly once via [`kpwm_core_free`].
#[allow(
    unsafe_code,
    reason = "C ABI entry point is the single designated FFI boundary"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kpwm_core_call(
    input_ptr: *const u8,
    input_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    catch_ffi_status(|| {
        // SAFETY: Caller upholds validity of non-null, aligned out pointers.
        unsafe { init_out_params(out_ptr, out_len)? };

        if input_ptr.is_null() || !protocol::is_valid_input_len(input_len) {
            return Err(Status::BadInput);
        }

        // SAFETY: `input_ptr` is non-null, `u8` has alignment 1, and `input_len` is
        // validated to be in `1..=MAX_INPUT_BYTES` (well below `isize::MAX`).
        let input_bytes = unsafe { std::slice::from_raw_parts(input_ptr, input_len) };
        let output_bytes = protocol::dispatch_json(input_bytes)?;

        // SAFETY: `init_out_params` succeeded, so both pointers are non-null and aligned.
        unsafe { write_output(output_bytes, out_ptr, out_len) }
    })
}

/// Free a buffer previously returned by [`kpwm_core_call`] or [`kpwm_core_version`].
///
/// Passing `(NULL, 0)` is a safe no-op returning `KPWM_STATUS_OK`.
///
/// # Safety
/// - When `ptr` is non-null, `(ptr, len)` must be the exact pair previously returned by
///   [`kpwm_core_call`] or [`kpwm_core_version`], and must not have been freed already.
#[allow(
    unsafe_code,
    reason = "C ABI deallocator must reclaim Rust-allocated Box<[u8]> buffers"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kpwm_core_free(ptr: *mut u8, len: usize) -> i32 {
    catch_ffi_status(|| {
        if ptr.is_null() {
            return if len == 0 {
                Ok(())
            } else {
                Err(Status::BadInput)
            };
        }

        if len == 0 || isize::try_from(len).is_err() {
            return Err(Status::BadInput);
        }

        let slice_ptr = ptr::slice_from_raw_parts_mut(ptr, len);
        // SAFETY: Caller passes the exact `(ptr, len)` produced by `write_output` via
        // `Box::<[u8]>::into_raw`, freeing it at most once.
        unsafe {
            drop(Box::from_raw(slice_ptr));
        }
        Ok(())
    })
}

/// Return library version metadata and supported operations as a UTF-8 JSON object.
///
/// # Safety
/// - `out_ptr` and `out_len` must be valid, properly aligned, non-overlapping writable
///   pointers for the duration of this call.
/// - On `KPWM_STATUS_OK`, the caller owns `(*out_ptr, *out_len)` and must release it
///   exactly once via [`kpwm_core_free`].
#[allow(
    unsafe_code,
    reason = "C ABI entry point is the single designated FFI boundary"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kpwm_core_version(out_ptr: *mut *mut u8, out_len: *mut usize) -> i32 {
    catch_ffi_status(|| {
        // SAFETY: Caller upholds validity of non-null, aligned out pointers.
        unsafe { init_out_params(out_ptr, out_len)? };

        let output_bytes = protocol::version_json()?;

        // SAFETY: `init_out_params` succeeded, so both pointers are non-null and aligned.
        unsafe { write_output(output_bytes, out_ptr, out_len) }
    })
}

fn catch_ffi_status<F>(operation: F) -> i32
where
    F: FnOnce() -> Result<(), Status>,
{
    match catch_unwind(AssertUnwindSafe(operation)) {
        Ok(Ok(())) => Status::Ok.as_raw(),
        Ok(Err(status)) => status.as_raw(),
        Err(_) => Status::InternalError.as_raw(),
    }
}

#[allow(
    unsafe_code,
    reason = "Initializes caller-provided C out-parameters after null and alignment checks"
)]
unsafe fn init_out_params(out_ptr: *mut *mut u8, out_len: *mut usize) -> Result<(), Status> {
    let ptr_valid = !out_ptr.is_null() && out_ptr.is_aligned();
    let len_valid = !out_len.is_null() && out_len.is_aligned();

    if ptr_valid {
        // SAFETY: `out_ptr` is non-null, aligned, and caller-provided writable storage.
        unsafe {
            out_ptr.write(ptr::null_mut());
        }
    }
    if len_valid {
        // SAFETY: `out_len` is non-null, aligned, and caller-provided writable storage.
        unsafe {
            out_len.write(0);
        }
    }

    if ptr_valid && len_valid {
        Ok(())
    } else {
        Err(Status::BadInput)
    }
}

#[allow(
    unsafe_code,
    reason = "Transfers ownership of a Box<[u8]> buffer to the C caller via raw pointers"
)]
unsafe fn write_output(
    bytes: Vec<u8>,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> Result<(), Status> {
    if bytes.is_empty() {
        return Err(Status::InternalError);
    }

    let boxed = bytes.into_boxed_slice();
    let len = boxed.len();
    let raw_ptr = Box::into_raw(boxed).cast::<u8>();

    // SAFETY: Caller verified `out_ptr` and `out_len` are non-null, aligned, and writable.
    unsafe {
        out_ptr.write(raw_ptr);
        out_len.write(len);
    }
    Ok(())
}

#[cfg(test)]
#[allow(
    unsafe_code,
    reason = "Tests exercise the C ABI entry points directly, including under Miri"
)]
mod tests {
    use super::*;
    use crate::protocol::{MAX_INPUT_BYTES, MAX_PING_MESSAGE_BYTES};

    fn take_output(ptr: *mut u8, len: usize) -> String {
        assert!(!ptr.is_null());
        assert!(len > 0);
        // SAFETY: Caller passes the `(ptr, len)` pair returned by `kpwm_core_call` or
        // `kpwm_core_version`, valid for `len` bytes until freed below.
        let bytes = unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec();
        // SAFETY: `(ptr, len)` was allocated by this library and is freed exactly once here.
        assert_eq!(unsafe { kpwm_core_free(ptr, len) }, KPWM_STATUS_OK);
        String::from_utf8(bytes).expect("FFI output must be valid UTF-8")
    }

    #[test]
    fn abi_constants_have_expected_values() {
        assert_eq!(KPWM_STATUS_OK, 0);
        assert_eq!(KPWM_STATUS_BAD_INPUT, 1);
        assert_eq!(KPWM_STATUS_UNKNOWN_OP, 2);
        assert_eq!(KPWM_STATUS_INTERNAL_ERROR, 3);
        assert_eq!(MAX_INPUT_BYTES, 16_777_216);
    }

    #[test]
    fn version_returns_expected_metadata_and_frees_cleanly() {
        let mut out_ptr: *mut u8 = ptr::null_mut();
        let mut out_len: usize = 99;

        // SAFETY: `out_ptr` and `out_len` are valid, aligned, non-overlapping stack locals.
        let status = unsafe { kpwm_core_version(&raw mut out_ptr, &raw mut out_len) };
        assert_eq!(status, KPWM_STATUS_OK);

        let text = take_output(out_ptr, out_len);
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(parsed["abi"], 1);
        let ops = parsed["operations"].as_array().unwrap();
        assert_eq!(ops.len(), 12);
        let expected_ops = [
            "core.ping",
            "merge.plan",
            "merge.plan_metadata",
            "sync.encode_client_request",
            "sync.decode_server_payload",
            "sync.decode_server_frame",
            "sync.validate_vault_name",
            "sync.validate_kdbx_header",
            "release_verify.verify_metadata",
            "release_verify.verify_root_chain",
            "release_verify.verify_artifact",
            "release_verify.pinned_anchor",
        ];
        for (idx, op) in expected_ops.iter().enumerate() {
            assert_eq!(ops[idx]["op"], *op);
            assert_eq!(ops[idx]["rules"], serde_json::json!([1]));
        }
    }

    #[test]
    fn version_rejects_null_and_misaligned_out_params() {
        let mut out_ptr: *mut u8 = ptr::dangling_mut();
        let mut out_len: usize = 42;

        // SAFETY: Null out-pointers are checked and rejected before dereference.
        let status = unsafe { kpwm_core_version(ptr::null_mut(), &raw mut out_len) };
        assert_eq!(status, KPWM_STATUS_BAD_INPUT);
        assert_eq!(out_len, 0);

        // SAFETY: Null out-pointers are checked and rejected before dereference.
        let status = unsafe { kpwm_core_version(&raw mut out_ptr, ptr::null_mut()) };
        assert_eq!(status, KPWM_STATUS_BAD_INPUT);
        assert!(out_ptr.is_null());

        let mut buf = [0_usize; 4];
        let base = (&raw mut buf).cast::<u8>();
        #[allow(
            clippy::cast_ptr_alignment,
            reason = "intentionally creating misaligned pointers to verify FFI rejection"
        )]
        let misaligned_ptr = base.wrapping_add(1).cast::<*mut u8>();
        #[allow(
            clippy::cast_ptr_alignment,
            reason = "intentionally creating misaligned pointers to verify FFI rejection"
        )]
        let misaligned_len = base.wrapping_add(1).cast::<usize>();
        assert!(!misaligned_ptr.is_aligned());
        assert!(!misaligned_len.is_aligned());
        let mut valid_len: usize = 7;
        let mut valid_ptr: *mut u8 = ptr::dangling_mut();

        // SAFETY: Misaligned out-pointers are checked via `is_aligned()` before dereference.
        let status = unsafe { kpwm_core_version(misaligned_ptr, &raw mut valid_len) };
        assert_eq!(status, KPWM_STATUS_BAD_INPUT);
        assert_eq!(valid_len, 0);

        // SAFETY: Misaligned out-pointers are checked via `is_aligned()` before dereference.
        let status = unsafe { kpwm_core_version(&raw mut valid_ptr, misaligned_len) };
        assert_eq!(status, KPWM_STATUS_BAD_INPUT);
        assert!(valid_ptr.is_null());
    }

    #[test]
    fn core_ping_round_trips_empty_and_max_length_messages() {
        let max_msg = "a".repeat(MAX_PING_MESSAGE_BYTES);
        for message in ["", "hello world", max_msg.as_str()] {
            let req = serde_json::json!({
                "op": "core.ping",
                "rules": 1,
                "input": { "message": message },
            })
            .to_string();

            let mut out_ptr: *mut u8 = ptr::null_mut();
            let mut out_len: usize = 0;
            // SAFETY: `req` bytes and out-parameter locals are valid for this call.
            let status = unsafe {
                kpwm_core_call(req.as_ptr(), req.len(), &raw mut out_ptr, &raw mut out_len)
            };
            assert_eq!(status, KPWM_STATUS_OK);

            let text = take_output(out_ptr, out_len);
            let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(parsed["op"], "core.ping");
            assert_eq!(parsed["rules"], 1);
            assert_eq!(parsed["output"]["message"], message);
        }
    }

    #[test]
    fn call_rejects_null_empty_oversized_and_invalid_utf8() {
        let mut out_ptr: *mut u8 = ptr::dangling_mut();
        let mut out_len: usize = 55;

        // SAFETY: NULL `input_ptr` is rejected before reading memory; out-params are valid locals.
        let status = unsafe { kpwm_core_call(ptr::null(), 10, &raw mut out_ptr, &raw mut out_len) };
        assert_eq!(status, KPWM_STATUS_BAD_INPUT);
        assert!(out_ptr.is_null());
        assert_eq!(out_len, 0);

        // Empty input length
        let sample = b"{}";
        out_ptr = ptr::dangling_mut();
        out_len = 55;
        // SAFETY: Zero length is rejected before reading memory; out-params are valid locals.
        let status =
            unsafe { kpwm_core_call(sample.as_ptr(), 0, &raw mut out_ptr, &raw mut out_len) };
        assert_eq!(status, KPWM_STATUS_BAD_INPUT);
        assert!(out_ptr.is_null());
        assert_eq!(out_len, 0);

        // Oversized input length is rejected before reading memory
        out_ptr = ptr::dangling_mut();
        out_len = 55;
        // SAFETY: Lengths above `MAX_INPUT_BYTES` are rejected before reading `input_ptr`.
        let status = unsafe {
            kpwm_core_call(
                sample.as_ptr(),
                MAX_INPUT_BYTES + 1,
                &raw mut out_ptr,
                &raw mut out_len,
            )
        };
        assert_eq!(status, KPWM_STATUS_BAD_INPUT);
        assert!(out_ptr.is_null());
        assert_eq!(out_len, 0);

        // Exact MAX_INPUT_BYTES boundary is accepted by length validator
        assert!(protocol::is_valid_input_len(MAX_INPUT_BYTES));
        assert!(!protocol::is_valid_input_len(0));
        assert!(!protocol::is_valid_input_len(MAX_INPUT_BYTES + 1));

        // Invalid UTF-8 bytes
        let invalid_utf8: [u8; 3] = [0xFF, 0xFE, 0xFD];
        out_ptr = ptr::dangling_mut();
        out_len = 55;
        // SAFETY: `invalid_utf8` slice and out-param locals are valid for this call.
        let status = unsafe {
            kpwm_core_call(
                invalid_utf8.as_ptr(),
                invalid_utf8.len(),
                &raw mut out_ptr,
                &raw mut out_len,
            )
        };
        assert_eq!(status, KPWM_STATUS_BAD_INPUT);
        assert!(out_ptr.is_null());
        assert_eq!(out_len, 0);

        // SAFETY: Null out-pointers are checked and rejected before dereference.
        let status = unsafe {
            kpwm_core_call(
                sample.as_ptr(),
                sample.len(),
                ptr::null_mut(),
                &raw mut out_len,
            )
        };
        assert_eq!(status, KPWM_STATUS_BAD_INPUT);

        // SAFETY: Null out-pointers are checked and rejected before dereference.
        let status = unsafe {
            kpwm_core_call(
                sample.as_ptr(),
                sample.len(),
                &raw mut out_ptr,
                ptr::null_mut(),
            )
        };
        assert_eq!(status, KPWM_STATUS_BAD_INPUT);
    }

    #[test]
    fn call_rejects_malformed_json_unknown_fields_arrays_and_oversized_ping() {
        let too_long = "x".repeat(MAX_PING_MESSAGE_BYTES + 1);
        let too_long_req = serde_json::json!({
            "op": "core.ping",
            "rules": 1,
            "input": { "message": too_long },
        })
        .to_string();

        let bad_cases = [
            "not json",
            "{}",
            "[]",
            "null",
            "true",
            "123",
            r#""core.ping""#,
            r#"["core.ping",1,{"message":"hi"}]"#,
            r#"{"op":"core.ping","rules":1,"input":["hi"]}"#,
            r#"["core.ping",1,["hi"]]"#,
            r#"{"op":"core.ping","rules":1,"input":null}"#,
            r#"{"op":"core.ping","rules":1,"input":"hi"}"#,
            r#"{"op":"core.ping","op":"core.ping","rules":1,"input":{"message":"hi"}}"#,
            r#"{"op":"core.ping","rules":1}"#,
            r#"{"op":"core.ping","rules":"1","input":{"message":"hi"}}"#,
            r#"{"op":"core.ping","rules":-1,"input":{"message":"hi"}}"#,
            r#"{"op":"core.ping","rules":1,"input":{"message":"hi"},"extra":true}"#,
            r#"{"op":"core.ping","rules":1,"input":{"message":"hi","extra":1}}"#,
            r#"{"op":"core.ping","rules":1,"input":{"message":123}}"#,
            r#"{"op":"core.ping","rules":1,"input":{}}"#,
            r#"{"op":"core.ping","rules":1,"input":{"message":"a","message":"b"}}"#,
            r#"{"op":"core.ping","rules":1,"input":{"message":"hi"}} trailing"#,
            too_long_req.as_str(),
        ];

        for case in bad_cases {
            let mut out_ptr: *mut u8 = ptr::dangling_mut();
            let mut out_len: usize = 99;
            // SAFETY: `case` bytes and out-param locals are valid for this call.
            let status = unsafe {
                kpwm_core_call(
                    case.as_ptr(),
                    case.len(),
                    &raw mut out_ptr,
                    &raw mut out_len,
                )
            };
            assert_eq!(status, KPWM_STATUS_BAD_INPUT, "case failed: {case}");
            assert!(out_ptr.is_null(), "out_ptr not cleared for: {case}");
            assert_eq!(out_len, 0, "out_len not cleared for: {case}");
        }
    }

    #[test]
    fn call_rejects_unknown_operation_and_unsupported_rules_version() {
        let cases = [
            r#"{"op":"unknown.op","rules":1,"input":{}}"#,
            r#"{"op":"core.ping","rules":0,"input":{"message":"hi"}}"#,
            r#"{"op":"core.ping","rules":2,"input":{"message":"hi"}}"#,
        ];

        for case in cases {
            let mut out_ptr: *mut u8 = ptr::dangling_mut();
            let mut out_len: usize = 99;
            // SAFETY: `case` bytes and out-param locals are valid for this call.
            let status = unsafe {
                kpwm_core_call(
                    case.as_ptr(),
                    case.len(),
                    &raw mut out_ptr,
                    &raw mut out_len,
                )
            };
            assert_eq!(status, KPWM_STATUS_UNKNOWN_OP, "case failed: {case}");
            assert!(out_ptr.is_null());
            assert_eq!(out_len, 0);
        }
    }

    #[test]
    fn forced_panic_inside_call_returns_internal_error_without_aborting() {
        let req = r#"{"op":"__test.panic","rules":1,"input":{}}"#;
        let mut out_ptr: *mut u8 = ptr::dangling_mut();
        let mut out_len: usize = 77;

        // SAFETY: `req` bytes and out-param locals are valid for this call.
        let status =
            unsafe { kpwm_core_call(req.as_ptr(), req.len(), &raw mut out_ptr, &raw mut out_len) };
        assert_eq!(status, KPWM_STATUS_INTERNAL_ERROR);
        assert!(out_ptr.is_null());
        assert_eq!(out_len, 0);
    }

    #[test]
    fn free_handles_null_and_invalid_arguments_safely() {
        // SAFETY: `(NULL, 0)` is a documented no-op.
        let status = unsafe { kpwm_core_free(ptr::null_mut(), 0) };
        assert_eq!(status, KPWM_STATUS_OK);

        // SAFETY: NULL with non-zero length is rejected before dereference.
        let status = unsafe { kpwm_core_free(ptr::null_mut(), 1) };
        assert_eq!(status, KPWM_STATUS_BAD_INPUT);

        // SAFETY: Zero length is rejected before constructing or freeing a Box.
        let status = unsafe { kpwm_core_free(ptr::dangling_mut(), 0) };
        assert_eq!(status, KPWM_STATUS_BAD_INPUT);

        // SAFETY: Lengths exceeding `isize::MAX` are rejected before freeing.
        let status = unsafe { kpwm_core_free(ptr::dangling_mut(), usize::MAX) };
        assert_eq!(status, KPWM_STATUS_BAD_INPUT);
    }

    #[test]
    fn write_output_rejects_empty_buffer() {
        let mut out_ptr: *mut u8 = ptr::null_mut();
        let mut out_len: usize = 0;
        // SAFETY: `out_ptr` and `out_len` are valid, aligned stack locals.
        let result = unsafe { write_output(Vec::new(), &raw mut out_ptr, &raw mut out_len) };
        assert_eq!(result, Err(Status::InternalError));
        assert!(out_ptr.is_null());
        assert_eq!(out_len, 0);
    }

    #[test]
    fn calls_are_independent_across_threads() {
        let handles: Vec<_> = (0..4)
            .map(|idx| {
                std::thread::spawn(move || {
                    let req = format!(
                        r#"{{"op":"core.ping","rules":1,"input":{{"message":"thread-{idx}"}}}}"#
                    );
                    let mut out_ptr: *mut u8 = ptr::null_mut();
                    let mut out_len: usize = 0;
                    // SAFETY: `req` bytes and out-param locals are valid for this call.
                    let status = unsafe {
                        kpwm_core_call(req.as_ptr(), req.len(), &raw mut out_ptr, &raw mut out_len)
                    };
                    assert_eq!(status, KPWM_STATUS_OK);
                    let text = take_output(out_ptr, out_len);
                    assert!(text.contains(&format!("thread-{idx}")));
                })
            })
            .collect();

        for handle in handles {
            handle.join().unwrap();
        }
    }

    #[test]
    fn merge_plan_round_trips_live_and_deletions_via_c_abi() {
        let id_live = "00112233445566778899aabbccddeeff";
        let id_del_wins = "11111111222222223333333344444444";
        let id_del_both = "22222222333333334444444455555555";
        let dig_a = "1111111111111111111111111111111111111111111111111111111111111111";
        let dig_b = "2222222222222222222222222222222222222222222222222222222222222222";
        let dig_c = "3333333333333333333333333333333333333333333333333333333333333333";

        let req = serde_json::json!({
            "op": "merge.plan",
            "rules": 1,
            "input": {
                "limits_local": { "history_max_items": 0, "history_max_size": -1 },
                "limits_remote": { "history_max_items": 0, "history_max_size": -1 },
                "entries": [
                    {
                        "id": id_live,
                        "local": {
                            "current": { "time": 1_766_700_100, "digest": dig_a, "size": 50 },
                            "history": []
                        },
                        "remote": {
                            "current": { "time": 1_766_700_100, "digest": dig_b, "size": 55 },
                            "history": []
                        }
                    },
                    {
                        "id": id_del_wins,
                        "local": {
                            "current": { "time": 1_766_700_100, "digest": dig_c, "size": 40 },
                            "history": []
                        },
                        "remote": null
                    }
                ],
                "deleted_local": [
                    { "id": id_del_both, "time": 1_766_700_100 }
                ],
                "deleted_remote": [
                    { "id": id_del_wins, "time": 1_766_700_200 },
                    { "id": id_del_both, "time": 1_766_700_250 }
                ]
            }
        })
        .to_string();

        let mut out_ptr: *mut u8 = ptr::null_mut();
        let mut out_len: usize = 0;
        // SAFETY: `req` bytes and out-parameter locals are valid for this call.
        let status =
            unsafe { kpwm_core_call(req.as_ptr(), req.len(), &raw mut out_ptr, &raw mut out_len) };
        assert_eq!(status, KPWM_STATUS_OK);

        let text = take_output(out_ptr, out_len);
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed["op"], "merge.plan");
        assert_eq!(parsed["rules"], 1);
        assert_eq!(
            parsed["output"],
            serde_json::json!({
                "effective_limits": { "history_max_items": 0, "history_max_size": -1 },
                "entries": [
                    {
                        "id": id_live,
                        "current": {
                            "source": { "side": "remote", "kind": "current" },
                            "time": 1_766_700_100,
                            "digest": dig_b,
                            "size": 55
                        },
                        "history": []
                    }
                ],
                "deleted": [
                    { "id": id_del_wins, "time": 1_766_700_200 },
                    { "id": id_del_both, "time": 1_766_700_250 }
                ],
                "local_changed": true,
                "remote_changed": false,
                "losing_edits_trimmed": 1
            })
        );
    }

    #[test]
    fn merge_plan_rejects_bad_inputs_nested_arrays_duplicate_keys_and_min_time_clamp() {
        let id = "00112233445566778899aabbccddeeff";
        let dig1 = "1111111111111111111111111111111111111111111111111111111111111111";
        let dig2 = "2222222222222222222222222222222222222222222222222222222222222222";

        let bad_cases = [
            // Positional JSON array for outer input
            r#"{"op":"merge.plan","rules":1,"input":[{"history_max_items":10,"history_max_size":-1},{"history_max_items":10,"history_max_size":-1},[],[],[]]}"#.to_string(),
            // Positional JSON array for nested limits_local
            r#"{"op":"merge.plan","rules":1,"input":{"limits_local":[10,-1],"limits_remote":{"history_max_items":10,"history_max_size":-1},"entries":[],"deleted_local":[],"deleted_remote":[]}}"#.to_string(),
            // Positional JSON array for nested entry element
            format!(r#"{{"op":"merge.plan","rules":1,"input":{{"limits_local":{{"history_max_items":10,"history_max_size":-1}},"limits_remote":{{"history_max_items":10,"history_max_size":-1}},"entries":[["{id}",{{"current":{{"time":100,"digest":"{dig1}","size":50}},"history":[]}},null]],"deleted_local":[],"deleted_remote":[]}}}}"#),
            // Positional JSON array for nested SideEntry
            format!(r#"{{"op":"merge.plan","rules":1,"input":{{"limits_local":{{"history_max_items":10,"history_max_size":-1}},"limits_remote":{{"history_max_items":10,"history_max_size":-1}},"entries":[{{"id":"{id}","local":[{{"time":100,"digest":"{dig1}","size":50}},[]],"remote":null}}],"deleted_local":[],"deleted_remote":[]}}}}"#),
            // Positional JSON array for nested InputRevision (current)
            format!(r#"{{"op":"merge.plan","rules":1,"input":{{"limits_local":{{"history_max_items":10,"history_max_size":-1}},"limits_remote":{{"history_max_items":10,"history_max_size":-1}},"entries":[{{"id":"{id}","local":{{"current":[100,"{dig1}",50],"history":[]}},"remote":null}}],"deleted_local":[],"deleted_remote":[]}}}}"#),
            // Positional JSON array for nested InputRevision (history)
            format!(r#"{{"op":"merge.plan","rules":1,"input":{{"limits_local":{{"history_max_items":10,"history_max_size":-1}},"limits_remote":{{"history_max_items":10,"history_max_size":-1}},"entries":[{{"id":"{id}","local":{{"current":{{"time":200,"digest":"{dig2}","size":50}},"history":[[100,"{dig1}",50]]}},"remote":null}}],"deleted_local":[],"deleted_remote":[]}}}}"#),
            // Positional JSON array for nested DeletedEntry
            format!(r#"{{"op":"merge.plan","rules":1,"input":{{"limits_local":{{"history_max_items":10,"history_max_size":-1}},"limits_remote":{{"history_max_items":10,"history_max_size":-1}},"entries":[],"deleted_local":[["{id}",100]],"deleted_remote":[]}}}}"#),
            // Unknown field in nested InputRevision
            format!(r#"{{"op":"merge.plan","rules":1,"input":{{"limits_local":{{"history_max_items":10,"history_max_size":-1}},"limits_remote":{{"history_max_items":10,"history_max_size":-1}},"entries":[{{"id":"{id}","local":{{"current":{{"time":100,"digest":"{dig1}","size":50,"extra":1}},"history":[]}},"remote":null}}],"deleted_local":[],"deleted_remote":[]}}}}"#),
            // Duplicate JSON key in input
            r#"{"op":"merge.plan","rules":1,"input":{"limits_local":{"history_max_items":10,"history_max_size":-1},"limits_local":{"history_max_items":10,"history_max_size":-1},"limits_remote":{"history_max_items":10,"history_max_size":-1},"entries":[],"deleted_local":[],"deleted_remote":[]}}"#.to_string(),
            // Duplicate JSON key in nested DeletedEntry
            format!(r#"{{"op":"merge.plan","rules":1,"input":{{"limits_local":{{"history_max_items":10,"history_max_size":-1}},"limits_remote":{{"history_max_items":10,"history_max_size":-1}},"entries":[],"deleted_local":[{{"id":"{id}","time":100,"time":200}}],"deleted_remote":[]}}}}"#),
            // Missing explicit "remote" key (omitted instead of null)
            format!(r#"{{"op":"merge.plan","rules":1,"input":{{"limits_local":{{"history_max_items":10,"history_max_size":-1}},"limits_remote":{{"history_max_items":10,"history_max_size":-1}},"entries":[{{"id":"{id}","local":{{"current":{{"time":100,"digest":"{dig1}","size":50}},"history":[]}}}}],"deleted_local":[],"deleted_remote":[]}}}}"#),
            // Both local and remote null
            format!(r#"{{"op":"merge.plan","rules":1,"input":{{"limits_local":{{"history_max_items":10,"history_max_size":-1}},"limits_remote":{{"history_max_items":10,"history_max_size":-1}},"entries":[{{"id":"{id}","local":null,"remote":null}}],"deleted_local":[],"deleted_remote":[]}}}}"#),
            // Invalid uppercase hex digest
            format!(r#"{{"op":"merge.plan","rules":1,"input":{{"limits_local":{{"history_max_items":10,"history_max_size":-1}},"limits_remote":{{"history_max_items":10,"history_max_size":-1}},"entries":[{{"id":"{id}","local":{{"current":{{"time":100,"digest":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","size":50}},"history":[]}},"remote":null}}],"deleted_local":[],"deleted_remote":[]}}}}"#),
            // History limit < -1
            r#"{"op":"merge.plan","rules":1,"input":{"limits_local":{"history_max_items":-2,"history_max_size":-1},"limits_remote":{"history_max_items":10,"history_max_size":-1},"entries":[],"deleted_local":[],"deleted_remote":[]}}"#.to_string(),
            // Duplicate ID in deleted_local
            format!(r#"{{"op":"merge.plan","rules":1,"input":{{"limits_local":{{"history_max_items":10,"history_max_size":-1}},"limits_remote":{{"history_max_items":10,"history_max_size":-1}},"entries":[],"deleted_local":[{{"id":"{id}","time":100}},{{"id":"{id}","time":200}}],"deleted_remote":[]}}}}"#),
            // Same-side live + deleted contradiction
            format!(r#"{{"op":"merge.plan","rules":1,"input":{{"limits_local":{{"history_max_items":10,"history_max_size":-1}},"limits_remote":{{"history_max_items":10,"history_max_size":-1}},"entries":[{{"id":"{id}","local":{{"current":{{"time":100,"digest":"{dig1}","size":50}},"history":[]}},"remote":null}}],"deleted_local":[{{"id":"{id}","time":200}}],"deleted_remote":[]}}}}"#),
            // Case 35: MIN_TIME clamp underflow when history_max_items != 0
            format!(r#"{{"op":"merge.plan","rules":1,"input":{{"limits_local":{{"history_max_items":1,"history_max_size":-1}},"limits_remote":{{"history_max_items":1,"history_max_size":-1}},"entries":[{{"id":"{id}","local":{{"current":{{"time":-62135596800,"digest":"{dig1}","size":36}},"history":[]}},"remote":{{"current":{{"time":-62135596800,"digest":"{dig2}","size":36}},"history":[]}}}}],"deleted_local":[],"deleted_remote":[]}}}}"#),
        ];

        for case in &bad_cases {
            let mut out_ptr: *mut u8 = ptr::dangling_mut();
            let mut out_len: usize = 99;
            // SAFETY: `case` bytes and out-param locals are valid for this call.
            let status = unsafe {
                kpwm_core_call(
                    case.as_ptr(),
                    case.len(),
                    &raw mut out_ptr,
                    &raw mut out_len,
                )
            };
            assert_eq!(status, KPWM_STATUS_BAD_INPUT, "case failed: {case}");
            assert!(out_ptr.is_null(), "out_ptr not cleared for: {case}");
            assert_eq!(out_len, 0, "out_len not cleared for: {case}");
        }

        // Unsupported rules versions for merge.plan return KPWM_STATUS_UNKNOWN_OP
        for bad_rules in [0_u32, 2_u32] {
            let req = format!(
                r#"{{"op":"merge.plan","rules":{bad_rules},"input":{{"limits_local":{{"history_max_items":10,"history_max_size":-1}},"limits_remote":{{"history_max_items":10,"history_max_size":-1}},"entries":[],"deleted_local":[],"deleted_remote":[]}}}}"#
            );
            let mut out_ptr: *mut u8 = ptr::dangling_mut();
            let mut out_len: usize = 99;
            // SAFETY: `req` bytes and out-param locals are valid for this call.
            let status = unsafe {
                kpwm_core_call(req.as_ptr(), req.len(), &raw mut out_ptr, &raw mut out_len)
            };
            assert_eq!(status, KPWM_STATUS_UNKNOWN_OP);
            assert!(out_ptr.is_null());
            assert_eq!(out_len, 0);
        }
    }

    #[test]
    fn merge_plan_calls_are_independent_across_threads() {
        let handles: Vec<_> = (0..4_u8)
            .map(|idx| {
                std::thread::spawn(move || {
                    let id = format!("{idx:02x}").repeat(16);
                    let time = 1_766_700_000_i64 + i64::from(idx);
                    let req = serde_json::json!({
                        "op": "merge.plan",
                        "rules": 1,
                        "input": {
                            "limits_local": { "history_max_items": 10, "history_max_size": -1 },
                            "limits_remote": { "history_max_items": 10, "history_max_size": -1 },
                            "entries": [],
                            "deleted_local": [{ "id": id, "time": time }],
                            "deleted_remote": []
                        }
                    })
                    .to_string();
                    let mut out_ptr: *mut u8 = ptr::null_mut();
                    let mut out_len: usize = 0;
                    // SAFETY: `req` bytes and out-param locals are valid for this call.
                    let status = unsafe {
                        kpwm_core_call(req.as_ptr(), req.len(), &raw mut out_ptr, &raw mut out_len)
                    };
                    assert_eq!(status, KPWM_STATUS_OK);
                    let text = take_output(out_ptr, out_len);
                    let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
                    assert_eq!(parsed["output"]["deleted"][0]["id"], id);
                    assert_eq!(parsed["output"]["deleted"][0]["time"], time);
                })
            })
            .collect();

        for handle in handles {
            handle.join().unwrap();
        }
    }

    fn call_json(req: &str) -> (i32, Option<serde_json::Value>) {
        let mut out_ptr: *mut u8 = ptr::dangling_mut();
        let mut out_len: usize = 99;
        // SAFETY: `req` bytes and out-param locals are valid for this call.
        let status =
            unsafe { kpwm_core_call(req.as_ptr(), req.len(), &raw mut out_ptr, &raw mut out_len) };
        if status != KPWM_STATUS_OK {
            assert!(out_ptr.is_null());
            assert_eq!(out_len, 0);
            return (status, None);
        }
        let text = take_output(out_ptr, out_len);
        (status, Some(serde_json::from_str(&text).unwrap()))
    }

    fn assert_encode_client_request(
        input: &serde_json::Value,
        expected: &keepasswm_core_sync_protocol::ClientRequest,
    ) {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;
        use keepasswm_core_sync_protocol::decode_client_request;

        let req = serde_json::json!({
            "op": "sync.encode_client_request",
            "rules": 1,
            "input": input
        })
        .to_string();
        let (status, resp) = call_json(&req);
        assert_eq!(status, KPWM_STATUS_OK);
        let resp = resp.unwrap();
        assert_eq!(resp["op"], "sync.encode_client_request");
        assert_eq!(resp["rules"], 1);
        assert_eq!(resp["output"]["ok"], true);
        let frame_bytes = STANDARD
            .decode(resp["output"]["frame_b64"].as_str().unwrap())
            .unwrap();
        assert_eq!(&decode_client_request(&frame_bytes).unwrap(), expected);
    }

    #[test]
    fn sync_encode_client_request_covers_all_variants_and_boundaries() {
        use keepasswm_core_sync_protocol::{
            BodyBytes, ClientRequest, RequestId, VaultHash, VaultName,
        };

        let hash_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let hash = VaultHash::parse_hex(hash_hex).unwrap();
        let v = |s: &str| VaultName::parse(s).unwrap();

        assert_encode_client_request(
            &serde_json::json!({ "op": "hello", "id": "1", "protocol_version": 1 }),
            &ClientRequest::Hello {
                id: RequestId::new(1),
                v: 1,
            },
        );
        assert_encode_client_request(
            &serde_json::json!({ "op": "ping", "id": "0" }),
            &ClientRequest::Ping {
                id: RequestId::new(0),
            },
        );
        assert_encode_client_request(
            &serde_json::json!({ "op": "ping", "id": "18446744073709551615" }),
            &ClientRequest::Ping {
                id: RequestId::new(u64::MAX),
            },
        );
        assert_encode_client_request(
            &serde_json::json!({ "op": "stat", "id": "3", "vault": "a.kdbx" }),
            &ClientRequest::Stat {
                id: RequestId::new(3),
                vault: v("a.kdbx"),
            },
        );
        assert_encode_client_request(
            &serde_json::json!({ "op": "get", "id": "4", "vault": "personal.kdbx" }),
            &ClientRequest::Get {
                id: RequestId::new(4),
                vault: v("personal.kdbx"),
            },
        );
        assert_encode_client_request(
            &serde_json::json!({ "op": "put", "id": "5", "vault": "personal.kdbx", "body_bytes": "12" }),
            &ClientRequest::Put {
                id: RequestId::new(5),
                vault: v("personal.kdbx"),
                expected_sha256: None,
                body_bytes: BodyBytes::MIN,
            },
        );
        assert_encode_client_request(
            &serde_json::json!({ "op": "put", "id": "6", "vault": "personal.kdbx", "expected_sha256": null, "body_bytes": "12" }),
            &ClientRequest::Put {
                id: RequestId::new(6),
                vault: v("personal.kdbx"),
                expected_sha256: None,
                body_bytes: BodyBytes::MIN,
            },
        );
        assert_encode_client_request(
            &serde_json::json!({ "op": "put", "id": "7", "vault": "work.vault.kdbx", "expected_sha256": hash_hex, "body_bytes": "67108864" }),
            &ClientRequest::Put {
                id: RequestId::new(7),
                vault: v("work.vault.kdbx"),
                expected_sha256: Some(hash),
                body_bytes: BodyBytes::MAX,
            },
        );
        assert_encode_client_request(
            &serde_json::json!({ "op": "subscribe", "id": "8", "vault": "personal.kdbx" }),
            &ClientRequest::Subscribe {
                id: RequestId::new(8),
                vault: v("personal.kdbx"),
            },
        );
        assert_encode_client_request(
            &serde_json::json!({ "op": "unsubscribe", "id": "9", "vault": "personal.kdbx" }),
            &ClientRequest::Unsubscribe {
                id: RequestId::new(9),
                vault: v("personal.kdbx"),
            },
        );
    }

    #[test]
    fn sync_encode_client_request_returns_domain_errors() {
        let domain_error_cases = [
            (
                serde_json::json!({ "op": "stat", "id": "1", "vault": "../secret.kdbx" }),
                "invalid_vault_name",
            ),
            (
                serde_json::json!({ "op": "get", "id": "1", "vault": ".hidden.kdbx" }),
                "invalid_vault_name",
            ),
            (
                serde_json::json!({ "op": "put", "id": "1", "vault": "bad", "body_bytes": "12" }),
                "invalid_vault_name",
            ),
            (
                serde_json::json!({
                    "op": "put", "id": "1", "vault": "a.kdbx",
                    "expected_sha256": "ABCDEF", "body_bytes": "12"
                }),
                "invalid_vault_hash",
            ),
            (
                serde_json::json!({ "op": "put", "id": "1", "vault": "a.kdbx", "body_bytes": "11" }),
                "body_too_small",
            ),
            (
                serde_json::json!({
                    "op": "put", "id": "1", "vault": "a.kdbx", "body_bytes": "67108865"
                }),
                "body_too_large",
            ),
            (
                serde_json::json!({ "op": "subscribe", "id": "1", "vault": "a..b.kdbx" }),
                "invalid_vault_name",
            ),
            (
                serde_json::json!({ "op": "unsubscribe", "id": "1", "vault": "a/b.kdbx" }),
                "invalid_vault_name",
            ),
        ];

        for (input, expected_error) in domain_error_cases {
            let req = serde_json::json!({
                "op": "sync.encode_client_request", "rules": 1, "input": input
            })
            .to_string();
            let (status, resp) = call_json(&req);
            assert_eq!(status, KPWM_STATUS_OK);
            let resp = resp.unwrap();
            assert_eq!(resp["output"]["ok"], false);
            assert_eq!(resp["output"]["error"], expected_error);
        }
    }

    #[test]
    fn sync_encode_client_request_rejects_bad_schema() {
        let bad_schema_cases = [
            r#"{"op":"sync.encode_client_request","rules":1,"input":["ping","1"]}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"bogus","id":"1"}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"ping","id":1}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"ping","id":"01"}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"ping","id":"+1"}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"ping","id":"18446744073709551616"}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"ping","op":"ping","id":"1"}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"ping","id":"1","extra":true}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"hello","id":"1"}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"hello","id":"1","protocol_version":null}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"hello","id":"1","protocol_version":1,"vault":"a.kdbx"}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"hello","id":"1","protocol_version":1,"vault":null}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"hello","id":"1","protocol_version":1,"expected_sha256":null}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"hello","id":"1","protocol_version":1,"body_bytes":"12"}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"ping","id":"1","protocol_version":1}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"ping","id":"1","protocol_version":null}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"ping","id":"1","vault":"a.kdbx"}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"ping","id":"1","expected_sha256":null}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"ping","id":"1","body_bytes":null}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"stat","id":"1"}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"stat","id":"1","vault":null}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"stat","id":"1","vault":"a.kdbx","protocol_version":1}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"stat","id":"1","vault":"a.kdbx","expected_sha256":null}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"stat","id":"1","vault":"a.kdbx","body_bytes":"12"}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"get","id":"1"}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"get","id":"1","vault":"a.kdbx","protocol_version":1}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"get","id":"1","vault":"a.kdbx","expected_sha256":null}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"get","id":"1","vault":"a.kdbx","body_bytes":"12"}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"subscribe","id":"1"}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"subscribe","id":"1","vault":"a.kdbx","protocol_version":1}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"subscribe","id":"1","vault":"a.kdbx","expected_sha256":null}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"subscribe","id":"1","vault":"a.kdbx","body_bytes":"12"}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"unsubscribe","id":"1"}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"unsubscribe","id":"1","vault":"a.kdbx","protocol_version":1}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"unsubscribe","id":"1","vault":"a.kdbx","expected_sha256":null}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"unsubscribe","id":"1","vault":"a.kdbx","body_bytes":"12"}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"put","id":"1","body_bytes":"12"}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"put","id":"1","vault":"a.kdbx"}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"put","id":"1","vault":"a.kdbx","body_bytes":12}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"put","id":"1","vault":"a.kdbx","body_bytes":null}}"#,
            r#"{"op":"sync.encode_client_request","rules":1,"input":{"op":"put","id":"1","vault":"a.kdbx","body_bytes":"12","protocol_version":1}}"#,
        ];

        for case in bad_schema_cases {
            let (status, resp) = call_json(case);
            assert_eq!(status, KPWM_STATUS_BAD_INPUT, "expected BAD_INPUT: {case}");
            assert!(resp.is_none());
        }
    }

    fn assert_server_message_round_trip(
        msg: &keepasswm_core_sync_protocol::ServerMessage,
        expected_json: &serde_json::Value,
    ) {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;
        use keepasswm_core_sync_protocol::{encode_server_message, encode_server_message_payload};

        let payload_b64 = STANDARD.encode(encode_server_message_payload(msg).unwrap());
        let frame_b64 = STANDARD.encode(encode_server_message(msg).unwrap());

        let req_payload = serde_json::json!({
            "op": "sync.decode_server_payload", "rules": 1, "input": { "payload_b64": payload_b64 }
        })
        .to_string();
        let (status, resp) = call_json(&req_payload);
        assert_eq!(status, KPWM_STATUS_OK);
        let resp = resp.unwrap();
        assert_eq!(resp["op"], "sync.decode_server_payload");
        assert_eq!(resp["rules"], 1);
        assert_eq!(resp["output"]["ok"], true);
        assert_eq!(&resp["output"]["message"], expected_json);

        let req_frame = serde_json::json!({
            "op": "sync.decode_server_frame", "rules": 1, "input": { "frame_b64": frame_b64 }
        })
        .to_string();
        let (status, resp) = call_json(&req_frame);
        assert_eq!(status, KPWM_STATUS_OK);
        let resp = resp.unwrap();
        assert_eq!(resp["op"], "sync.decode_server_frame");
        assert_eq!(resp["rules"], 1);
        assert_eq!(resp["output"]["ok"], true);
        assert_eq!(&resp["output"]["message"], expected_json);
    }

    #[test]
    fn sync_decode_server_covers_responses_and_64bit_boundaries() {
        use keepasswm_core_sync_protocol::{
            BodyBytes, RequestId, ServerMessage, VaultHash, VaultStat,
        };

        let hash_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let hash = VaultHash::parse_hex(hash_hex).unwrap();

        assert_server_message_round_trip(
            &ServerMessage::HelloOk {
                id: RequestId::new(u64::MAX),
                v: 1,
                server_version: "keepasswm-syncd/0.1.0".to_owned(),
                max_vault_bytes: BodyBytes::MAX,
                features: vec!["subscribe".to_owned(), "atomic-put".to_owned()],
            },
            &serde_json::json!({
                "kind": "hello_ok", "id": "18446744073709551615", "protocol_version": 1,
                "server_version": "keepasswm-syncd/0.1.0", "max_vault_bytes": "67108864",
                "features": ["subscribe", "atomic-put"]
            }),
        );
        assert_server_message_round_trip(
            &ServerMessage::Pong {
                id: RequestId::new(u64::MAX),
            },
            &serde_json::json!({ "kind": "pong", "id": "18446744073709551615" }),
        );
        assert_server_message_round_trip(
            &ServerMessage::StatOk {
                id: RequestId::new(10),
                stat: VaultStat::Missing,
            },
            &serde_json::json!({
                "kind": "stat_ok", "id": "10",
                "stat": { "exists": false, "sha256": null, "size": "0", "mtime": "0" }
            }),
        );
        assert_server_message_round_trip(
            &ServerMessage::StatOk {
                id: RequestId::new(11),
                stat: VaultStat::Present {
                    sha256: hash,
                    size: u64::MAX,
                    mtime: i64::MIN,
                },
            },
            &serde_json::json!({
                "kind": "stat_ok", "id": "11",
                "stat": {
                    "exists": true, "sha256": hash_hex,
                    "size": "18446744073709551615", "mtime": "-9223372036854775808"
                }
            }),
        );
        assert_server_message_round_trip(
            &ServerMessage::UnsubscribeOk {
                id: RequestId::new(12),
            },
            &serde_json::json!({ "kind": "unsubscribe_ok", "id": "12" }),
        );
        assert_server_message_round_trip(
            &ServerMessage::GetOk {
                id: RequestId::new(13),
                sha256: hash,
                mtime: i64::MAX,
                body_bytes: BodyBytes::MIN,
            },
            &serde_json::json!({
                "kind": "get_ok", "id": "13", "sha256": hash_hex,
                "size": "12", "mtime": "9223372036854775807", "body_bytes": "12"
            }),
        );
    }

    #[test]
    fn sync_decode_server_covers_errors_events_and_malformed_inputs() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;
        use keepasswm_core_sync_protocol::{
            ErrorCode, MAX_HEADER_BYTES, RequestId, ServerMessage, VaultHash, VaultName, VaultStat,
        };

        let hash_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let hash = VaultHash::parse_hex(hash_hex).unwrap();

        assert_server_message_round_trip(
            &ServerMessage::Error {
                id: Some(RequestId::new(14)),
                error: ErrorCode::Conflict,
                message: "vault hash mismatch".to_owned(),
                current: Some(VaultStat::Present {
                    sha256: hash,
                    size: 4096,
                    mtime: 1_766_700_000,
                }),
            },
            &serde_json::json!({
                "kind": "error", "id": "14", "code": "conflict",
                "message": "vault hash mismatch",
                "current": {
                    "exists": true, "sha256": hash_hex, "size": "4096", "mtime": "1766700000"
                }
            }),
        );
        assert_server_message_round_trip(
            &ServerMessage::Error {
                id: None,
                error: ErrorCode::BadRequest,
                message: "malformed frame".to_owned(),
                current: None,
            },
            &serde_json::json!({
                "kind": "error", "id": null, "code": "bad_request",
                "message": "malformed frame", "current": null
            }),
        );
        assert_server_message_round_trip(
            &ServerMessage::Changed {
                vault: VaultName::parse("personal.kdbx").unwrap(),
                stat: VaultStat::Missing,
            },
            &serde_json::json!({
                "kind": "changed", "vault": "personal.kdbx",
                "stat": { "exists": false, "sha256": null, "size": "0", "mtime": "0" }
            }),
        );
        assert_server_message_round_trip(
            &ServerMessage::Heartbeat,
            &serde_json::json!({ "kind": "heartbeat" }),
        );

        let (status, resp) = call_json(
            r#"{"op":"sync.decode_server_payload","rules":1,"input":{"payload_b64":""}}"#,
        );
        assert_eq!(status, KPWM_STATUS_OK);
        assert_eq!(
            resp.unwrap()["output"],
            serde_json::json!({ "ok": false, "error": "invalid_framing" })
        );

        let oversized_b64 = STANDARD.encode(vec![0_u8; MAX_HEADER_BYTES + 1]);
        let oversized_req = serde_json::json!({
            "op": "sync.decode_server_payload", "rules": 1, "input": { "payload_b64": oversized_b64 }
        })
        .to_string();
        let (status, resp) = call_json(&oversized_req);
        assert_eq!(status, KPWM_STATUS_OK);
        assert_eq!(
            resp.unwrap()["output"],
            serde_json::json!({ "ok": false, "error": "header_too_large" })
        );

        for bad_b64 in ["!!!", "YQ", "YQ= =", " YQ==", "AB=="] {
            for (op, key) in [
                ("sync.decode_server_payload", "payload_b64"),
                ("sync.decode_server_frame", "frame_b64"),
                ("sync.validate_kdbx_header", "header_b64"),
            ] {
                let req = serde_json::json!({ "op": op, "rules": 1, "input": { key: bad_b64 } })
                    .to_string();
                let (status, resp) = call_json(&req);
                assert_eq!(status, KPWM_STATUS_BAD_INPUT, "{op} with {bad_b64}");
                assert!(resp.is_none());
            }
        }
    }

    #[test]
    fn sync_validators_and_unsupported_rules_behave_as_specified() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;

        // Valid vault name
        let (status, resp) = call_json(
            r#"{"op":"sync.validate_vault_name","rules":1,"input":{"vault":"personal.kdbx"}}"#,
        );
        assert_eq!(status, KPWM_STATUS_OK);
        let resp = resp.unwrap();
        assert_eq!(resp["op"], "sync.validate_vault_name");
        assert_eq!(resp["rules"], 1);
        assert_eq!(
            resp["output"],
            serde_json::json!({ "valid": true, "error": null })
        );

        // Invalid vault name
        let (status, resp) = call_json(
            r#"{"op":"sync.validate_vault_name","rules":1,"input":{"vault":"../secret.kdbx"}}"#,
        );
        assert_eq!(status, KPWM_STATUS_OK);
        assert_eq!(
            resp.unwrap()["output"],
            serde_json::json!({ "valid": false, "error": "invalid_vault_name" })
        );

        // Valid KDBX 4 header
        let valid_kdbx_b64 =
            STANDARD.encode([0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5, 0, 0, 4, 0]);
        let req = serde_json::json!({
            "op": "sync.validate_kdbx_header",
            "rules": 1,
            "input": { "header_b64": valid_kdbx_b64 }
        })
        .to_string();
        let (status, resp) = call_json(&req);
        assert_eq!(status, KPWM_STATUS_OK);
        let resp = resp.unwrap();
        assert_eq!(resp["op"], "sync.validate_kdbx_header");
        assert_eq!(resp["rules"], 1);
        assert_eq!(resp["output"], serde_json::json!({ "valid": true }));

        // Invalid empty KDBX header
        let (status, resp) =
            call_json(r#"{"op":"sync.validate_kdbx_header","rules":1,"input":{"header_b64":""}}"#);
        assert_eq!(status, KPWM_STATUS_OK);
        assert_eq!(
            resp.unwrap()["output"],
            serde_json::json!({ "valid": false })
        );

        // Structural bad inputs (positional arrays, unknown fields, wrong types)
        for bad in [
            r#"{"op":"sync.validate_vault_name","rules":1,"input":["a.kdbx"]}"#,
            r#"{"op":"sync.validate_vault_name","rules":1,"input":{"vault":"a.kdbx","extra":1}}"#,
            r#"{"op":"sync.validate_kdbx_header","rules":1,"input":[""]}"#,
            r#"{"op":"sync.validate_kdbx_header","rules":1,"input":{"header_b64":"","extra":1}}"#,
            r#"{"op":"sync.decode_server_payload","rules":1,"input":[""]}"#,
            r#"{"op":"sync.decode_server_frame","rules":1,"input":[""]}"#,
        ] {
            let (status, resp) = call_json(bad);
            assert_eq!(status, KPWM_STATUS_BAD_INPUT, "case failed: {bad}");
            assert!(resp.is_none());
        }

        // Unsupported rules versions for all sync.* ops return KPWM_STATUS_UNKNOWN_OP
        for op in [
            "sync.encode_client_request",
            "sync.decode_server_payload",
            "sync.decode_server_frame",
            "sync.validate_vault_name",
            "sync.validate_kdbx_header",
            "release_verify.verify_metadata",
            "release_verify.verify_root_chain",
            "release_verify.verify_artifact",
            "release_verify.pinned_anchor",
        ] {
            for bad_rules in [0_u32, 2_u32] {
                let req =
                    serde_json::json!({ "op": op, "rules": bad_rules, "input": {} }).to_string();
                let (status, resp) = call_json(&req);
                assert_eq!(status, KPWM_STATUS_UNKNOWN_OP, "{op} rules={bad_rules}");
                assert!(resp.is_none());
            }
        }
    }

    #[test]
    fn release_verify_artifact_ffi_checks_pass() {
        let dig_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let dig_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        let req = serde_json::json!({
            "op": "release_verify.verify_artifact",
            "rules": 1,
            "input": {
                "expected_length": "1024",
                "expected_sha256": dig_a,
                "actual_length": "1024",
                "actual_sha256": dig_a
            }
        })
        .to_string();
        let (status, resp) = call_json(&req);
        assert_eq!(status, KPWM_STATUS_OK);
        let resp = resp.unwrap();
        assert_eq!(resp["op"], "release_verify.verify_artifact");
        assert_eq!(resp["rules"], 1);
        assert_eq!(resp["output"], serde_json::json!({ "ok": true }));

        for (exp_len, exp_sha, act_len, act_sha, exp_err) in [
            ("1024", dig_a, "1023", dig_a, "artifact_length_mismatch"),
            ("1024", dig_a, "1024", dig_b, "artifact_digest_mismatch"),
            ("1024", "BAD", "1024", dig_a, "invalid_digest"),
            ("1024", dig_a, "1024", "BAD", "invalid_digest"),
        ] {
            let req = serde_json::json!({
                "op": "release_verify.verify_artifact",
                "rules": 1,
                "input": {
                    "expected_length": exp_len,
                    "expected_sha256": exp_sha,
                    "actual_length": act_len,
                    "actual_sha256": act_sha
                }
            })
            .to_string();
            let (status, resp) = call_json(&req);
            assert_eq!(status, KPWM_STATUS_OK);
            assert_eq!(
                resp.unwrap()["output"],
                serde_json::json!({ "ok": false, "error": exp_err })
            );
        }
    }

    #[test]
    fn release_verify_metadata_and_chain_ffi_boundary_checks_pass() {
        let dig_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

        let bad_chain = serde_json::json!({
            "op": "release_verify.verify_root_chain",
            "rules": 1,
            "input": {
                "now_utc": "1800000000",
                "expected_genesis_sha256": dig_a,
                "genesis_root_json": "{not json",
                "root_updates": []
            }
        })
        .to_string();
        let (status, resp) = call_json(&bad_chain);
        assert_eq!(status, KPWM_STATUS_OK);
        assert_eq!(
            resp.unwrap()["output"],
            serde_json::json!({ "ok": false, "error": "malformed_json" })
        );

        let bad_meta = serde_json::json!({
            "op": "release_verify.verify_metadata",
            "rules": 1,
            "input": {
                "now_utc": "1800000000",
                "channel": "stable",
                "embedded_genesis_sha256": dig_a,
                "embedded_root_json": "{not json",
                "cached_state": null,
                "fetched_root_updates": [],
                "fetched_timestamp_json": "{}",
                "fetched_snapshot_json": null,
                "fetched_targets_json": null,
                "expected_target": {
                    "target_path": "stable/keepasswm-desktop/2.8.0-wm.12/app.AppImage",
                    "repo": "keepasswm-desktop",
                    "platform": "linux-x86_64",
                    "artifact_kind": "appimage",
                    "installed_version": "2.8.0-wm.11",
                    "installed_monotonic_build": "41",
                    "allow_same_version": false,
                    "android_package_id": null,
                    "installed_android_version_code": null
                }
            }
        })
        .to_string();
        let (status, resp) = call_json(&bad_meta);
        assert_eq!(status, KPWM_STATUS_OK);
        assert_eq!(
            resp.unwrap()["output"],
            serde_json::json!({ "ok": false, "error": "malformed_json", "next_state": null })
        );

        let bad_channel = serde_json::json!({
            "op": "release_verify.verify_metadata",
            "rules": 1,
            "input": {
                "now_utc": "1800000000",
                "channel": "nightly",
                "embedded_genesis_sha256": dig_a,
                "embedded_root_json": "{}",
                "cached_state": null,
                "fetched_root_updates": [],
                "fetched_timestamp_json": "{}",
                "fetched_snapshot_json": null,
                "fetched_targets_json": null,
                "expected_target": {
                    "target_path": "stable/keepasswm-desktop/2.8.0-wm.12/app.AppImage",
                    "repo": "keepasswm-desktop",
                    "platform": "linux-x86_64",
                    "artifact_kind": "appimage",
                    "installed_version": "2.8.0-wm.11",
                    "installed_monotonic_build": "41",
                    "allow_same_version": false,
                    "android_package_id": null,
                    "installed_android_version_code": null
                }
            }
        })
        .to_string();
        let (status, resp) = call_json(&bad_channel);
        assert_eq!(status, KPWM_STATUS_OK);
        assert_eq!(
            resp.unwrap()["output"],
            serde_json::json!({ "ok": false, "error": "channel_mismatch", "next_state": null })
        );

        for bad in [
            r#"{"op":"release_verify.verify_artifact","rules":1,"input":["1","a","1","a"]}"#,
            r#"{"op":"release_verify.verify_artifact","rules":1,"input":{"expected_length":1,"expected_sha256":"a","actual_length":"1","actual_sha256":"a"}}"#,
            r#"{"op":"release_verify.verify_artifact","rules":1,"input":{"expected_length":"1","expected_sha256":"a","actual_length":"1","actual_sha256":"a","extra":1}}"#,
            r#"{"op":"release_verify.verify_root_chain","rules":1,"input":[]}"#,
            r#"{"op":"release_verify.verify_metadata","rules":1,"input":[]}"#,
        ] {
            let (status, resp) = call_json(bad);
            assert_eq!(status, KPWM_STATUS_BAD_INPUT, "case failed: {bad}");
            assert!(resp.is_none());
        }
    }

    #[test]
    fn release_verify_metadata_rejects_positional_nested_arrays() {
        let dig_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

        let positional_cached_state = serde_json::json!({
            "op": "release_verify.verify_metadata",
            "rules": 1,
            "input": {
                "now_utc": "1800000000",
                "channel": "stable",
                "embedded_genesis_sha256": dig_a,
                "embedded_root_json": "{}",
                "cached_state": [dig_a, "{}", null, null, null],
                "fetched_root_updates": [],
                "fetched_timestamp_json": "{}",
                "fetched_snapshot_json": null,
                "fetched_targets_json": null,
                "expected_target": {
                    "target_path": "stable/keepasswm-desktop/2.8.0-wm.12/app.AppImage",
                    "repo": "keepasswm-desktop",
                    "platform": "linux-x86_64",
                    "artifact_kind": "appimage",
                    "installed_version": "2.8.0-wm.11",
                    "installed_monotonic_build": "41",
                    "allow_same_version": false,
                    "android_package_id": null,
                    "installed_android_version_code": null
                }
            }
        })
        .to_string();

        let positional_expected_target = serde_json::json!({
            "op": "release_verify.verify_metadata",
            "rules": 1,
            "input": {
                "now_utc": "1800000000",
                "channel": "stable",
                "embedded_genesis_sha256": dig_a,
                "embedded_root_json": "{}",
                "cached_state": null,
                "fetched_root_updates": [],
                "fetched_timestamp_json": "{}",
                "fetched_snapshot_json": null,
                "fetched_targets_json": null,
                "expected_target": [
                    "stable/keepasswm-desktop/2.8.0-wm.12/app.AppImage",
                    "keepasswm-desktop",
                    "linux-x86_64",
                    "appimage",
                    "2.8.0-wm.11",
                    "41",
                    false,
                    null,
                    null
                ]
            }
        })
        .to_string();

        for bad in [
            positional_cached_state.as_str(),
            positional_expected_target.as_str(),
        ] {
            let (status, resp) = call_json(bad);
            assert_eq!(status, KPWM_STATUS_BAD_INPUT, "case failed: {bad}");
            assert!(resp.is_none());
        }
    }

    #[test]
    fn release_verify_pinned_anchor_ffi_checks_pass() {
        use keepasswm_core_release_verify::{
            PREVIEW_GENESIS_ROOT_JSON, PREVIEW_GENESIS_ROOT_SHA256, STABLE_GENESIS_ROOT_JSON,
            STABLE_GENESIS_ROOT_SHA256,
        };

        for (channel, expected_sha, expected_json) in [
            (
                "stable",
                STABLE_GENESIS_ROOT_SHA256,
                STABLE_GENESIS_ROOT_JSON,
            ),
            (
                "preview",
                PREVIEW_GENESIS_ROOT_SHA256,
                PREVIEW_GENESIS_ROOT_JSON,
            ),
        ] {
            let req = serde_json::json!({
                "op": "release_verify.pinned_anchor",
                "rules": 1,
                "input": { "channel": channel }
            })
            .to_string();
            let (status, resp) = call_json(&req);
            assert_eq!(status, KPWM_STATUS_OK);
            let resp = resp.unwrap();
            assert_eq!(resp["op"], "release_verify.pinned_anchor");
            assert_eq!(resp["rules"], 1);
            assert_eq!(resp["output"]["channel"], channel);
            assert_eq!(resp["output"]["genesis_sha256"], expected_sha);
            assert_eq!(resp["output"]["root_json"], expected_json);
        }

        for bad in [
            r#"{"op":"release_verify.pinned_anchor","rules":1,"input":{"channel":"nightly"}}"#,
            r#"{"op":"release_verify.pinned_anchor","rules":1,"input":{"channel":""}}"#,
            r#"{"op":"release_verify.pinned_anchor","rules":1,"input":{"channel":"STABLE"}}"#,
            r#"{"op":"release_verify.pinned_anchor","rules":1,"input":{"channel":"stable","extra":1}}"#,
            r#"{"op":"release_verify.pinned_anchor","rules":1,"input":["stable"]}"#,
            r#"{"op":"release_verify.pinned_anchor","rules":1,"input":{}}"#,
            r#"{"op":"release_verify.pinned_anchor","rules":1,"input":{"channel":1}}"#,
        ] {
            let (status, resp) = call_json(bad);
            assert_eq!(status, KPWM_STATUS_BAD_INPUT, "case failed: {bad}");
            assert!(resp.is_none());
        }
    }
}

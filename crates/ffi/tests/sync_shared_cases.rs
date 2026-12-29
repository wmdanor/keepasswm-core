#[cfg(test)]
#[allow(
    unsafe_code,
    reason = "Integration tests exercise kpwm_core_call and kpwm_core_free directly over shared sync-protocol JSON cases"
)]
mod tests {
    use std::ptr;

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use keepasswm_core::{KPWM_STATUS_OK, kpwm_core_call, kpwm_core_free};
    use keepasswm_core_sync_protocol::{
        ClientRequest, MAX_HEADER_BYTES, decode_client_request, encode_frame_prefix,
    };
    use serde::Deserialize;
    use serde_json::{Value, json};

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CaseEnvelope<V> {
        id: String,
        #[serde(rename = "description")]
        _description: String,
        protocol: String,
        kind: String,
        vectors: Vec<V>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ValidClientVector {
        id: String,
        #[serde(rename = "description")]
        _description: String,
        framed_hex: String,
        #[serde(rename = "payload_hex")]
        _payload_hex: String,
        expected_op: String,
        expected_id: u64,
        expected_body_bytes: Option<u64>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ValidServerVector {
        id: String,
        #[serde(rename = "description")]
        _description: String,
        framed_hex: String,
        payload_hex: String,
        expected_kind: String,
        expected_id: Option<u64>,
        expected_body_bytes: Option<u64>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ValueVector {
        id: String,
        #[serde(rename = "description")]
        _description: String,
        value: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct InvalidFrameVector {
        id: String,
        #[serde(rename = "description")]
        _description: String,
        framed_hex: Option<String>,
        payload_hex: Option<String>,
        oversized_payload_bytes: Option<usize>,
        expected_error: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct KdbxHeaderVector {
        id: String,
        #[serde(rename = "description")]
        _description: String,
        bytes_hex: String,
        valid: bool,
    }

    fn call_ffi(request_json: &str) -> Value {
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
        assert_eq!(status, KPWM_STATUS_OK, "FFI call failed: {request_json}");
        assert!(!out_ptr.is_null());
        assert!(out_len > 0);
        // SAFETY: `kpwm_core_call` returned `KPWM_STATUS_OK`, so `(out_ptr, out_len)` is valid.
        let bytes = unsafe { std::slice::from_raw_parts(out_ptr, out_len) }.to_vec();
        // SAFETY: `(out_ptr, out_len)` was allocated by `kpwm_core_call` and is freed once here.
        assert_eq!(unsafe { kpwm_core_free(out_ptr, out_len) }, KPWM_STATUS_OK);
        let text = String::from_utf8(bytes).expect("FFI response must be valid UTF-8");
        serde_json::from_str(&text).expect("FFI response must be valid JSON")
    }

    fn decode_hex(hex: &str) -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0, "hex string must have even length");
        let bytes = hex.as_bytes();
        let (pairs, rem) = bytes.as_chunks::<2>();
        assert_eq!(rem, b"");
        pairs
            .iter()
            .map(|pair| {
                let s = std::str::from_utf8(pair).expect("ASCII hex");
                u8::from_str_radix(s, 16).expect("valid hex byte")
            })
            .collect()
    }

    fn client_request_to_ffi_input(req: &ClientRequest) -> Value {
        match req {
            ClientRequest::Hello { id, v } => json!({
                "op": "hello",
                "id": id.to_string(),
                "protocol_version": v,
            }),
            ClientRequest::Ping { id } => json!({
                "op": "ping",
                "id": id.to_string(),
            }),
            ClientRequest::Stat { id, vault } => json!({
                "op": "stat",
                "id": id.to_string(),
                "vault": vault.as_str(),
            }),
            ClientRequest::Get { id, vault } => json!({
                "op": "get",
                "id": id.to_string(),
                "vault": vault.as_str(),
            }),
            ClientRequest::Put {
                id,
                vault,
                expected_sha256,
                body_bytes,
            } => json!({
                "op": "put",
                "id": id.to_string(),
                "vault": vault.as_str(),
                "expected_sha256": expected_sha256.map(keepasswm_core_sync_protocol::VaultHash::to_hex_string),
                "body_bytes": body_bytes.get().to_string(),
            }),
            ClientRequest::Subscribe { id, vault } => json!({
                "op": "subscribe",
                "id": id.to_string(),
                "vault": vault.as_str(),
            }),
            ClientRequest::Unsubscribe { id, vault } => json!({
                "op": "unsubscribe",
                "id": id.to_string(),
                "vault": vault.as_str(),
            }),
        }
    }

    fn run_valid_client_vector(vec: &ValidClientVector) {
        let framed_bytes = decode_hex(&vec.framed_hex);
        let domain_req = decode_client_request(&framed_bytes)
            .unwrap_or_else(|err| panic!("vector {} decode failed: {err}", vec.id));
        let input = client_request_to_ffi_input(&domain_req);
        assert_eq!(input["op"], vec.expected_op, "vector {}", vec.id);
        assert_eq!(
            input["id"],
            vec.expected_id.to_string(),
            "vector {}",
            vec.id
        );
        if let Some(expected_body) = vec.expected_body_bytes {
            assert_eq!(
                input["body_bytes"],
                expected_body.to_string(),
                "vector {}",
                vec.id
            );
        }

        let ffi_req = json!({
            "op": "sync.encode_client_request",
            "rules": 1,
            "input": input,
        })
        .to_string();
        let resp = call_ffi(&ffi_req);
        assert_eq!(resp["op"], "sync.encode_client_request");
        assert_eq!(resp["rules"], 1);
        assert_eq!(resp["output"]["ok"], true, "vector {}", vec.id);
        let frame_b64 = resp["output"]["frame_b64"]
            .as_str()
            .expect("frame_b64 string");
        let encoded_bytes = STANDARD.decode(frame_b64).expect("valid standard base64");
        assert_eq!(
            encoded_bytes, framed_bytes,
            "vector {} canonical framed bytes mismatch",
            vec.id
        );
    }

    fn run_valid_server_vector(vec: &ValidServerVector) {
        let framed_bytes = decode_hex(&vec.framed_hex);
        let payload_bytes = decode_hex(&vec.payload_hex);

        let payload_req = json!({
            "op": "sync.decode_server_payload",
            "rules": 1,
            "input": { "payload_b64": STANDARD.encode(&payload_bytes) }
        })
        .to_string();
        let payload_resp = call_ffi(&payload_req);
        assert_eq!(payload_resp["op"], "sync.decode_server_payload");
        assert_eq!(payload_resp["rules"], 1);
        assert_eq!(payload_resp["output"]["ok"], true, "vector {}", vec.id);

        let frame_req = json!({
            "op": "sync.decode_server_frame",
            "rules": 1,
            "input": { "frame_b64": STANDARD.encode(&framed_bytes) }
        })
        .to_string();
        let frame_resp = call_ffi(&frame_req);
        assert_eq!(frame_resp["op"], "sync.decode_server_frame");
        assert_eq!(frame_resp["rules"], 1);
        assert_eq!(frame_resp["output"]["ok"], true, "vector {}", vec.id);

        assert_eq!(
            payload_resp["output"]["message"], frame_resp["output"]["message"],
            "vector {} payload vs frame decode mismatch",
            vec.id
        );

        let msg = &frame_resp["output"]["message"];
        assert_eq!(msg["kind"], vec.expected_kind, "vector {}", vec.id);
        match vec.expected_id {
            Some(expected_id) => {
                assert_eq!(msg["id"], expected_id.to_string(), "vector {}", vec.id);
            }
            None => {
                assert!(
                    msg.get("id").is_none() || msg["id"].is_null(),
                    "vector {} unexpected id: {msg}",
                    vec.id
                );
            }
        }
        if let Some(expected_body) = vec.expected_body_bytes {
            assert_eq!(
                msg["body_bytes"],
                expected_body.to_string(),
                "vector {}",
                vec.id
            );
            assert_eq!(msg["size"], expected_body.to_string(), "vector {}", vec.id);
        }
    }

    fn run_invalid_server_vector(vec: &InvalidFrameVector) {
        match (
            &vec.framed_hex,
            &vec.payload_hex,
            vec.oversized_payload_bytes,
        ) {
            (Some(framed_hex), None, None) => {
                let bytes = decode_hex(framed_hex);
                let req = json!({
                    "op": "sync.decode_server_frame",
                    "rules": 1,
                    "input": { "frame_b64": STANDARD.encode(&bytes) }
                })
                .to_string();
                let resp = call_ffi(&req);
                assert_eq!(resp["output"]["ok"], false, "vector {}", vec.id);
                assert_eq!(
                    resp["output"]["error"], vec.expected_error,
                    "vector {}",
                    vec.id
                );
            }
            (None, Some(payload_hex), None) => {
                let payload = decode_hex(payload_hex);
                let req = json!({
                    "op": "sync.decode_server_payload",
                    "rules": 1,
                    "input": { "payload_b64": STANDARD.encode(&payload) }
                })
                .to_string();
                let resp = call_ffi(&req);
                assert_eq!(resp["output"]["ok"], false, "vector {}", vec.id);
                assert_eq!(
                    resp["output"]["error"], vec.expected_error,
                    "vector {}",
                    vec.id
                );

                if !payload.is_empty() && payload.len() <= MAX_HEADER_BYTES {
                    let mut framed = encode_frame_prefix(payload.len())
                        .expect("valid prefix")
                        .to_vec();
                    framed.extend_from_slice(&payload);
                    let framed_req = json!({
                        "op": "sync.decode_server_frame",
                        "rules": 1,
                        "input": { "frame_b64": STANDARD.encode(&framed) }
                    })
                    .to_string();
                    let framed_resp = call_ffi(&framed_req);
                    assert_eq!(framed_resp["output"]["ok"], false, "vector {}", vec.id);
                    assert_eq!(
                        framed_resp["output"]["error"], vec.expected_error,
                        "framed vector {}",
                        vec.id
                    );
                }
            }
            (None, None, Some(oversized_len)) => {
                let payload = vec![0x00_u8; oversized_len];
                let req = json!({
                    "op": "sync.decode_server_payload",
                    "rules": 1,
                    "input": { "payload_b64": STANDARD.encode(&payload) }
                })
                .to_string();
                let resp = call_ffi(&req);
                assert_eq!(resp["output"]["ok"], false, "vector {}", vec.id);
                assert_eq!(
                    resp["output"]["error"], vec.expected_error,
                    "vector {}",
                    vec.id
                );
            }
            _ => panic!("vector {} must specify exactly one input form", vec.id),
        }
    }

    fn run_invalid_vault_name_vector(vec: &ValueVector) {
        let req = json!({
            "op": "sync.validate_vault_name",
            "rules": 1,
            "input": { "vault": vec.value }
        })
        .to_string();
        let resp = call_ffi(&req);
        assert_eq!(resp["output"]["valid"], false, "vector {}", vec.id);
        assert_eq!(
            resp["output"]["error"], "invalid_vault_name",
            "vector {}",
            vec.id
        );

        let encode_req = json!({
            "op": "sync.encode_client_request",
            "rules": 1,
            "input": { "op": "stat", "id": "1", "vault": vec.value }
        })
        .to_string();
        let encode_resp = call_ffi(&encode_req);
        assert_eq!(encode_resp["output"]["ok"], false, "vector {}", vec.id);
        assert_eq!(
            encode_resp["output"]["error"], "invalid_vault_name",
            "vector {}",
            vec.id
        );
    }

    fn run_invalid_hash_vector(vec: &ValueVector) {
        let req = json!({
            "op": "sync.encode_client_request",
            "rules": 1,
            "input": {
                "op": "put",
                "id": "1",
                "vault": "personal.kdbx",
                "expected_sha256": vec.value,
                "body_bytes": "12"
            }
        })
        .to_string();
        let resp = call_ffi(&req);
        assert_eq!(resp["output"]["ok"], false, "vector {}", vec.id);
        assert_eq!(
            resp["output"]["error"], "invalid_vault_hash",
            "vector {}",
            vec.id
        );
    }

    fn run_kdbx_header_vector(vec: &KdbxHeaderVector) {
        let bytes = decode_hex(&vec.bytes_hex);
        let req = json!({
            "op": "sync.validate_kdbx_header",
            "rules": 1,
            "input": { "header_b64": STANDARD.encode(&bytes) }
        })
        .to_string();
        let resp = call_ffi(&req);
        assert_eq!(resp["output"]["valid"], vec.valid, "vector {}", vec.id);
    }

    /// Runs representative shared `cases/sync-protocol/` fixtures under Miri without host
    /// filesystem syscalls.
    #[test]
    fn embedded_sync_shared_cases_round_trip_cleanly_including_under_miri() {
        let client_cases: CaseEnvelope<ValidClientVector> = serde_json::from_str(include_str!(
            "../../../cases/sync-protocol/01_valid_client_requests.json"
        ))
        .expect("valid client json");
        assert_eq!(client_cases.id, "01_valid_client_requests");
        assert_eq!(client_cases.protocol, "kpwm-sync-v1");
        assert_eq!(client_cases.kind, "valid_client_requests");
        for vec in client_cases.vectors.iter().take(5) {
            run_valid_client_vector(vec);
        }

        let server_cases: CaseEnvelope<ValidServerVector> = serde_json::from_str(include_str!(
            "../../../cases/sync-protocol/02_valid_server_messages.json"
        ))
        .expect("valid server json");
        for vec in server_cases.vectors.iter().take(6) {
            run_valid_server_vector(vec);
        }

        let vault_cases: CaseEnvelope<ValueVector> = serde_json::from_str(include_str!(
            "../../../cases/sync-protocol/03_invalid_vault_names.json"
        ))
        .expect("invalid vault json");
        for vec in vault_cases.vectors.iter().take(3) {
            run_invalid_vault_name_vector(vec);
        }

        let hash_cases: CaseEnvelope<ValueVector> = serde_json::from_str(include_str!(
            "../../../cases/sync-protocol/04_invalid_hashes.json"
        ))
        .expect("invalid hash json");
        for vec in hash_cases.vectors.iter().take(3) {
            run_invalid_hash_vector(vec);
        }

        let invalid_server_cases: CaseEnvelope<InvalidFrameVector> = serde_json::from_str(
            include_str!("../../../cases/sync-protocol/06_invalid_server_frames.json"),
        )
        .expect("invalid server json");
        for vec in invalid_server_cases.vectors.iter().take(5) {
            run_invalid_server_vector(vec);
        }

        let kdbx_cases: CaseEnvelope<KdbxHeaderVector> = serde_json::from_str(include_str!(
            "../../../cases/sync-protocol/07_kdbx_headers.json"
        ))
        .expect("kdbx headers json");
        for vec in kdbx_cases.vectors.iter().take(4) {
            run_kdbx_header_vector(vec);
        }
    }

    #[cfg(not(miri))]
    #[test]
    fn all_shared_sync_protocol_cases_execute_through_kpwm_core_call() {
        use std::fs;
        use std::path::Path;

        let cases_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("cases")
            .join("sync-protocol");

        let client_cases: CaseEnvelope<ValidClientVector> = serde_json::from_str(
            &fs::read_to_string(cases_dir.join("01_valid_client_requests.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(client_cases.id, "01_valid_client_requests");
        assert_eq!(client_cases.protocol, "kpwm-sync-v1");
        assert_eq!(client_cases.kind, "valid_client_requests");
        assert!(!client_cases.vectors.is_empty());
        for vec in &client_cases.vectors {
            run_valid_client_vector(vec);
        }

        let server_cases: CaseEnvelope<ValidServerVector> = serde_json::from_str(
            &fs::read_to_string(cases_dir.join("02_valid_server_messages.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(server_cases.id, "02_valid_server_messages");
        assert_eq!(server_cases.protocol, "kpwm-sync-v1");
        assert_eq!(server_cases.kind, "valid_server_messages");
        assert!(!server_cases.vectors.is_empty());
        for vec in &server_cases.vectors {
            run_valid_server_vector(vec);
        }

        let invalid_vaults: CaseEnvelope<ValueVector> = serde_json::from_str(
            &fs::read_to_string(cases_dir.join("03_invalid_vault_names.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(invalid_vaults.id, "03_invalid_vault_names");
        assert_eq!(invalid_vaults.protocol, "kpwm-sync-v1");
        assert_eq!(invalid_vaults.kind, "invalid_vault_names");
        assert!(!invalid_vaults.vectors.is_empty());
        for vec in &invalid_vaults.vectors {
            run_invalid_vault_name_vector(vec);
        }

        let invalid_hashes: CaseEnvelope<ValueVector> = serde_json::from_str(
            &fs::read_to_string(cases_dir.join("04_invalid_hashes.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(invalid_hashes.id, "04_invalid_hashes");
        assert_eq!(invalid_hashes.protocol, "kpwm-sync-v1");
        assert_eq!(invalid_hashes.kind, "invalid_hashes");
        assert!(!invalid_hashes.vectors.is_empty());
        for vec in &invalid_hashes.vectors {
            run_invalid_hash_vector(vec);
        }

        let invalid_servers: CaseEnvelope<InvalidFrameVector> = serde_json::from_str(
            &fs::read_to_string(cases_dir.join("06_invalid_server_frames.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(invalid_servers.id, "06_invalid_server_frames");
        assert_eq!(invalid_servers.protocol, "kpwm-sync-v1");
        assert_eq!(invalid_servers.kind, "invalid_server_frames");
        assert!(!invalid_servers.vectors.is_empty());
        for vec in &invalid_servers.vectors {
            run_invalid_server_vector(vec);
        }

        let kdbx_headers: CaseEnvelope<KdbxHeaderVector> = serde_json::from_str(
            &fs::read_to_string(cases_dir.join("07_kdbx_headers.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(kdbx_headers.id, "07_kdbx_headers");
        assert_eq!(kdbx_headers.protocol, "kpwm-sync-v1");
        assert_eq!(kdbx_headers.kind, "kdbx_headers");
        assert!(!kdbx_headers.vectors.is_empty());
        for vec in &kdbx_headers.vectors {
            run_kdbx_header_vector(vec);
        }
    }
}

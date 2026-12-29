#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::{Path, PathBuf};

    use keepasswm_core_sync_protocol::{
        ClientRequest, MAX_HEADER_BYTES, ProtocolError, ServerMessage, VaultHash, VaultName,
        decode_client_request, decode_client_request_payload, decode_server_message,
        decode_server_message_payload, encode_client_request, encode_client_request_payload,
        encode_frame_prefix, encode_server_message, encode_server_message_payload,
        validate_kdbx_header,
    };
    use serde::Deserialize;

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
        payload_hex: String,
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

    fn cases_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("cases")
            .join("sync-protocol")
    }

    fn decode_hex(hex: &str) -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0, "hex string must have even length");
        let bytes = hex.as_bytes();
        let (pairs, rem) = bytes.as_chunks::<2>();
        assert_eq!(rem, b"");
        pairs
            .iter()
            .map(|pair| {
                let s = std::str::from_utf8(pair).unwrap();
                u8::from_str_radix(s, 16).unwrap()
            })
            .collect()
    }

    fn client_op_name(req: &ClientRequest) -> &'static str {
        match req {
            ClientRequest::Hello { .. } => "hello",
            ClientRequest::Ping { .. } => "ping",
            ClientRequest::Stat { .. } => "stat",
            ClientRequest::Get { .. } => "get",
            ClientRequest::Put { .. } => "put",
            ClientRequest::Subscribe { .. } => "subscribe",
            ClientRequest::Unsubscribe { .. } => "unsubscribe",
        }
    }

    fn server_kind_name(msg: &ServerMessage) -> &'static str {
        match msg {
            ServerMessage::HelloOk { .. } => "hello_ok",
            ServerMessage::Pong { .. } => "pong",
            ServerMessage::StatOk { .. } => "stat_ok",
            ServerMessage::UnsubscribeOk { .. } => "unsubscribe_ok",
            ServerMessage::GetOk { .. } => "get_ok",
            ServerMessage::Error { .. } => "error",
            ServerMessage::Changed { .. } => "changed",
            ServerMessage::Heartbeat => "heartbeat",
        }
    }

    #[test]
    fn shared_cases_directory_contains_expected_files() {
        let dir = cases_dir();
        let files: BTreeSet<String> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| {
                Path::new(name)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
            })
            .collect();

        let expected: BTreeSet<String> = [
            "01_valid_client_requests.json",
            "02_valid_server_messages.json",
            "03_invalid_vault_names.json",
            "04_invalid_hashes.json",
            "05_invalid_client_frames.json",
            "06_invalid_server_frames.json",
            "07_kdbx_headers.json",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        assert_eq!(files, expected);
    }

    #[test]
    fn shared_valid_client_requests_decode_and_round_trip() {
        let raw = fs::read_to_string(cases_dir().join("01_valid_client_requests.json")).unwrap();
        let case: CaseEnvelope<ValidClientVector> = serde_json::from_str(&raw).unwrap();
        assert_eq!(case.id, "01_valid_client_requests");
        assert_eq!(case.protocol, "kpwm-sync-v1");
        assert_eq!(case.kind, "valid_client_requests");
        assert!(!case.vectors.is_empty());

        for vec in &case.vectors {
            let framed_bytes = decode_hex(&vec.framed_hex);
            let payload_bytes = decode_hex(&vec.payload_hex);

            let parsed_framed = decode_client_request(&framed_bytes)
                .unwrap_or_else(|err| panic!("vector {} framed decode failed: {err}", vec.id));
            let parsed_payload = decode_client_request_payload(&payload_bytes)
                .unwrap_or_else(|err| panic!("vector {} payload decode failed: {err}", vec.id));
            assert_eq!(parsed_framed, parsed_payload, "vector {} mismatch", vec.id);

            assert_eq!(
                client_op_name(&parsed_framed),
                vec.expected_op,
                "vector {} op mismatch",
                vec.id
            );
            assert_eq!(
                parsed_framed.id().get(),
                vec.expected_id,
                "vector {} id mismatch",
                vec.id
            );
            assert_eq!(
                parsed_framed
                    .body_bytes()
                    .map(keepasswm_core_sync_protocol::BodyBytes::get),
                vec.expected_body_bytes,
                "vector {} body_bytes mismatch",
                vec.id
            );

            let encoded_payload = encode_client_request_payload(&parsed_framed).unwrap();
            assert_eq!(
                encoded_payload, payload_bytes,
                "vector {} canonical payload mismatch",
                vec.id
            );

            let encoded_framed = encode_client_request(&parsed_framed).unwrap();
            assert_eq!(
                encoded_framed, framed_bytes,
                "vector {} canonical framed bytes mismatch",
                vec.id
            );
        }
    }

    #[test]
    fn shared_valid_server_messages_decode_and_round_trip() {
        let raw = fs::read_to_string(cases_dir().join("02_valid_server_messages.json")).unwrap();
        let case: CaseEnvelope<ValidServerVector> = serde_json::from_str(&raw).unwrap();
        assert_eq!(case.id, "02_valid_server_messages");
        assert_eq!(case.protocol, "kpwm-sync-v1");
        assert_eq!(case.kind, "valid_server_messages");
        assert!(!case.vectors.is_empty());

        for vec in &case.vectors {
            let framed_bytes = decode_hex(&vec.framed_hex);
            let payload_bytes = decode_hex(&vec.payload_hex);

            let parsed_framed = decode_server_message(&framed_bytes)
                .unwrap_or_else(|err| panic!("vector {} framed decode failed: {err}", vec.id));
            let parsed_payload = decode_server_message_payload(&payload_bytes)
                .unwrap_or_else(|err| panic!("vector {} payload decode failed: {err}", vec.id));
            assert_eq!(parsed_framed, parsed_payload, "vector {} mismatch", vec.id);

            assert_eq!(
                server_kind_name(&parsed_framed),
                vec.expected_kind,
                "vector {} kind mismatch",
                vec.id
            );
            assert_eq!(
                parsed_framed
                    .id()
                    .map(keepasswm_core_sync_protocol::RequestId::get),
                vec.expected_id,
                "vector {} id mismatch",
                vec.id
            );
            assert_eq!(
                parsed_framed
                    .body_bytes()
                    .map(keepasswm_core_sync_protocol::BodyBytes::get),
                vec.expected_body_bytes,
                "vector {} body_bytes mismatch",
                vec.id
            );

            let encoded_payload = encode_server_message_payload(&parsed_framed).unwrap();
            assert_eq!(
                encoded_payload, payload_bytes,
                "vector {} canonical payload mismatch",
                vec.id
            );

            let encoded_framed = encode_server_message(&parsed_framed).unwrap();
            assert_eq!(
                encoded_framed, framed_bytes,
                "vector {} canonical framed bytes mismatch",
                vec.id
            );
        }
    }

    #[test]
    fn shared_invalid_vault_names_are_rejected() {
        let raw = fs::read_to_string(cases_dir().join("03_invalid_vault_names.json")).unwrap();
        let case: CaseEnvelope<ValueVector> = serde_json::from_str(&raw).unwrap();
        assert_eq!(case.id, "03_invalid_vault_names");
        assert_eq!(case.protocol, "kpwm-sync-v1");
        assert_eq!(case.kind, "invalid_vault_names");
        assert!(!case.vectors.is_empty());

        for vec in &case.vectors {
            assert_eq!(
                VaultName::parse(&vec.value),
                Err(ProtocolError::InvalidVaultName),
                "vector {} unexpectedly accepted: {:?}",
                vec.id,
                vec.value
            );
        }
    }

    #[test]
    fn shared_invalid_hashes_are_rejected() {
        let raw = fs::read_to_string(cases_dir().join("04_invalid_hashes.json")).unwrap();
        let case: CaseEnvelope<ValueVector> = serde_json::from_str(&raw).unwrap();
        assert_eq!(case.id, "04_invalid_hashes");
        assert_eq!(case.protocol, "kpwm-sync-v1");
        assert_eq!(case.kind, "invalid_hashes");
        assert!(!case.vectors.is_empty());

        for vec in &case.vectors {
            assert_eq!(
                VaultHash::parse_hex(&vec.value),
                Err(ProtocolError::InvalidVaultHash),
                "vector {} unexpectedly accepted: {:?}",
                vec.id,
                vec.value
            );
        }
    }

    #[test]
    fn shared_invalid_client_frames_return_expected_errors() {
        let raw = fs::read_to_string(cases_dir().join("05_invalid_client_frames.json")).unwrap();
        let case: CaseEnvelope<InvalidFrameVector> = serde_json::from_str(&raw).unwrap();
        assert_eq!(case.id, "05_invalid_client_frames");
        assert_eq!(case.protocol, "kpwm-sync-v1");
        assert_eq!(case.kind, "invalid_client_frames");
        assert!(!case.vectors.is_empty());

        for vec in &case.vectors {
            match (
                &vec.framed_hex,
                &vec.payload_hex,
                vec.oversized_payload_bytes,
            ) {
                (Some(framed_hex), None, None) => {
                    let bytes = decode_hex(framed_hex);
                    let err = decode_client_request(&bytes)
                        .expect_err(&format!("vector {} unexpectedly decoded", vec.id));
                    assert_eq!(
                        err.as_str(),
                        vec.expected_error,
                        "vector {} wrong error variant: got {err:?}",
                        vec.id
                    );
                }
                (None, Some(payload_hex), None) => {
                    let payload = decode_hex(payload_hex);
                    let err = decode_client_request_payload(&payload)
                        .expect_err(&format!("vector {} unexpectedly decoded", vec.id));
                    assert_eq!(
                        err.as_str(),
                        vec.expected_error,
                        "vector {} wrong error variant: got {err:?}",
                        vec.id
                    );
                    if !payload.is_empty() && payload.len() <= MAX_HEADER_BYTES {
                        let mut framed = encode_frame_prefix(payload.len()).unwrap().to_vec();
                        framed.extend_from_slice(&payload);
                        let framed_err = decode_client_request(&framed)
                            .expect_err(&format!("framed vector {} unexpectedly decoded", vec.id));
                        assert_eq!(framed_err, err, "framed vector {} error mismatch", vec.id);
                    }
                }
                (None, None, Some(oversized_len)) => {
                    let payload = vec![0x00_u8; oversized_len];
                    let err = decode_client_request_payload(&payload)
                        .expect_err(&format!("vector {} unexpectedly decoded", vec.id));
                    assert_eq!(
                        err.as_str(),
                        vec.expected_error,
                        "vector {} wrong error variant: got {err:?}",
                        vec.id
                    );
                }
                _ => panic!("vector {} must specify exactly one input form", vec.id),
            }
        }
    }

    #[test]
    fn shared_invalid_server_frames_return_expected_errors() {
        let raw = fs::read_to_string(cases_dir().join("06_invalid_server_frames.json")).unwrap();
        let case: CaseEnvelope<InvalidFrameVector> = serde_json::from_str(&raw).unwrap();
        assert_eq!(case.id, "06_invalid_server_frames");
        assert_eq!(case.protocol, "kpwm-sync-v1");
        assert_eq!(case.kind, "invalid_server_frames");
        assert!(!case.vectors.is_empty());

        for vec in &case.vectors {
            match (
                &vec.framed_hex,
                &vec.payload_hex,
                vec.oversized_payload_bytes,
            ) {
                (Some(framed_hex), None, None) => {
                    let bytes = decode_hex(framed_hex);
                    let err = decode_server_message(&bytes)
                        .expect_err(&format!("vector {} unexpectedly decoded", vec.id));
                    assert_eq!(
                        err.as_str(),
                        vec.expected_error,
                        "vector {} wrong error variant: got {err:?}",
                        vec.id
                    );
                }
                (None, Some(payload_hex), None) => {
                    let payload = decode_hex(payload_hex);
                    let err = decode_server_message_payload(&payload)
                        .expect_err(&format!("vector {} unexpectedly decoded", vec.id));
                    assert_eq!(
                        err.as_str(),
                        vec.expected_error,
                        "vector {} wrong error variant: got {err:?}",
                        vec.id
                    );
                    if !payload.is_empty() && payload.len() <= MAX_HEADER_BYTES {
                        let mut framed = encode_frame_prefix(payload.len()).unwrap().to_vec();
                        framed.extend_from_slice(&payload);
                        let framed_err = decode_server_message(&framed)
                            .expect_err(&format!("framed vector {} unexpectedly decoded", vec.id));
                        assert_eq!(framed_err, err, "framed vector {} error mismatch", vec.id);
                    }
                }
                (None, None, Some(oversized_len)) => {
                    let payload = vec![0x00_u8; oversized_len];
                    let err = decode_server_message_payload(&payload)
                        .expect_err(&format!("vector {} unexpectedly decoded", vec.id));
                    assert_eq!(
                        err.as_str(),
                        vec.expected_error,
                        "vector {} wrong error variant: got {err:?}",
                        vec.id
                    );
                }
                _ => panic!("vector {} must specify exactly one input form", vec.id),
            }
        }
    }

    #[test]
    fn shared_kdbx_headers_match_expected_validity() {
        let raw = fs::read_to_string(cases_dir().join("07_kdbx_headers.json")).unwrap();
        let case: CaseEnvelope<KdbxHeaderVector> = serde_json::from_str(&raw).unwrap();
        assert_eq!(case.id, "07_kdbx_headers");
        assert_eq!(case.protocol, "kpwm-sync-v1");
        assert_eq!(case.kind, "kdbx_headers");
        assert!(!case.vectors.is_empty());

        for vec in &case.vectors {
            let bytes = decode_hex(&vec.bytes_hex);
            let result = validate_kdbx_header(&bytes);
            if vec.valid {
                assert_eq!(result, Ok(()), "vector {} should be valid KDBX", vec.id);
            } else {
                assert_eq!(
                    result,
                    Err(ProtocolError::InvalidKdbxHeader),
                    "vector {} should be rejected as invalid KDBX",
                    vec.id
                );
            }
        }
    }
}

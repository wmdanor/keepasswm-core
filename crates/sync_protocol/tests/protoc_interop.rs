#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    use keepasswm_core_sync_protocol::{
        BodyBytes, ClientRequest, ErrorCode, PROTOCOL_VERSION, RequestId, ServerMessage, VaultHash,
        VaultName, VaultStat, decode_client_request_payload, decode_server_message_payload,
        encode_client_request_payload, encode_server_message_payload,
    };
    use serde::Deserialize;

    #[derive(Debug, Deserialize)]
    struct CaseEnvelope<V> {
        vectors: Vec<V>,
    }

    #[derive(Debug, Deserialize)]
    struct ValidVector {
        id: String,
        payload_hex: String,
    }

    fn repo_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
    }

    fn proto_dir() -> PathBuf {
        repo_root().join("proto")
    }

    fn proto_file() -> PathBuf {
        proto_dir().join("sync_v1.proto")
    }

    fn decode_hex(hex: &str) -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0);
        let (pairs, rem) = hex.as_bytes().as_chunks::<2>();
        assert_eq!(rem, b"");
        pairs
            .iter()
            .map(|pair| {
                let s = std::str::from_utf8(pair).unwrap();
                u8::from_str_radix(s, 16).unwrap()
            })
            .collect()
    }

    fn run_protoc(mode_flag: &str, input: &[u8]) -> Vec<u8> {
        let mut child = Command::new("protoc")
            .arg(format!("--proto_path={}", proto_dir().display()))
            .arg(mode_flag)
            .arg(proto_file())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("protoc must be installed to run Protobuf schema interoperability tests");

        {
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(input).unwrap();
        }

        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "protoc {mode_flag} failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    }

    fn protoc_encode(message_name: &str, text_proto: &str) -> Vec<u8> {
        run_protoc(
            &format!("--encode=keepasswm.sync.v1.{message_name}"),
            text_proto.as_bytes(),
        )
    }

    fn protoc_decode(message_name: &str, wire_bytes: &[u8]) -> String {
        let out = run_protoc(
            &format!("--decode=keepasswm.sync.v1.{message_name}"),
            wire_bytes,
        );
        String::from_utf8(out).unwrap()
    }

    fn proto_bytes_literal(bytes: &[u8]) -> String {
        use std::fmt::Write as _;
        let mut s = String::with_capacity(bytes.len().saturating_mul(4).saturating_add(2));
        s.push('"');
        for &b in bytes {
            let _ = write!(&mut s, "\\x{b:02x}");
        }
        s.push('"');
        s
    }

    #[test]
    fn protoc_compiles_canonical_proto_schema_cleanly() {
        let descriptor_path =
            std::env::temp_dir().join(format!("kpwm_sync_v1_descriptor_{}.pb", std::process::id()));
        let output = Command::new("protoc")
            .arg(format!("--proto_path={}", proto_dir().display()))
            .arg(format!(
                "--descriptor_set_out={}",
                descriptor_path.display()
            ))
            .arg(proto_file())
            .output()
            .expect("protoc must be installed");
        let _ = fs::remove_file(&descriptor_path);
        assert!(
            output.status.success(),
            "protoc failed to compile proto/sync_v1.proto: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn protoc_round_trips_all_shared_valid_client_vectors() {
        let raw = fs::read_to_string(
            repo_root()
                .join("cases")
                .join("sync-protocol")
                .join("01_valid_client_requests.json"),
        )
        .unwrap();
        let case: CaseEnvelope<ValidVector> = serde_json::from_str(&raw).unwrap();
        assert!(!case.vectors.is_empty());

        for vec in &case.vectors {
            let payload = decode_hex(&vec.payload_hex);
            let parsed = decode_client_request_payload(&payload)
                .unwrap_or_else(|e| panic!("vector {} decode failed: {e}", vec.id));
            let prost_bytes = encode_client_request_payload(&parsed).unwrap();
            assert_eq!(prost_bytes, payload, "vector {} prost bytes differ", vec.id);

            let text_proto = protoc_decode("ClientFrame", &prost_bytes);
            let protoc_bytes = protoc_encode("ClientFrame", &text_proto);
            assert_eq!(
                protoc_bytes, prost_bytes,
                "vector {} protoc re-encode bytes differ (text:\n{text_proto})",
                vec.id
            );
            assert_eq!(
                decode_client_request_payload(&protoc_bytes).unwrap(),
                parsed,
                "vector {} protoc -> prost decode mismatch",
                vec.id
            );
        }
    }

    #[test]
    fn protoc_round_trips_all_shared_valid_server_vectors() {
        let raw = fs::read_to_string(
            repo_root()
                .join("cases")
                .join("sync-protocol")
                .join("02_valid_server_messages.json"),
        )
        .unwrap();
        let case: CaseEnvelope<ValidVector> = serde_json::from_str(&raw).unwrap();
        assert!(!case.vectors.is_empty());

        for vec in &case.vectors {
            let payload = decode_hex(&vec.payload_hex);
            let parsed = decode_server_message_payload(&payload)
                .unwrap_or_else(|e| panic!("vector {} decode failed: {e}", vec.id));
            let prost_bytes = encode_server_message_payload(&parsed).unwrap();
            assert_eq!(prost_bytes, payload, "vector {} prost bytes differ", vec.id);

            let text_proto = protoc_decode("ServerFrame", &prost_bytes);
            let protoc_bytes = protoc_encode("ServerFrame", &text_proto);
            assert_eq!(
                protoc_bytes, prost_bytes,
                "vector {} protoc re-encode bytes differ (text:\n{text_proto})",
                vec.id
            );
            assert_eq!(
                decode_server_message_payload(&protoc_bytes).unwrap(),
                parsed,
                "vector {} protoc -> prost decode mismatch",
                vec.id
            );
        }
    }

    #[test]
    fn protoc_and_prost_are_byte_identical_for_all_client_requests() {
        let hash = VaultHash::parse_hex(
            "deadbeef0123456789abcdef0123456789abcdef0123456789abcdefcafebabe",
        )
        .unwrap();
        let hash_lit = proto_bytes_literal(hash.as_bytes());
        let vault = VaultName::parse("family.kdbx").unwrap();

        let client_cases: Vec<(String, ClientRequest)> = vec![
            (
                "id: 42 hello { protocol_version: 1 }".to_owned(),
                ClientRequest::Hello {
                    id: RequestId::new(42),
                    v: PROTOCOL_VERSION,
                },
            ),
            (
                "id: 0 ping {}".to_owned(),
                ClientRequest::Ping {
                    id: RequestId::new(0),
                },
            ),
            (
                "id: 18446744073709551615 stat { vault: \"family.kdbx\" }".to_owned(),
                ClientRequest::Stat {
                    id: RequestId::new(u64::MAX),
                    vault: vault.clone(),
                },
            ),
            (
                "id: 7 get { vault: \"family.kdbx\" }".to_owned(),
                ClientRequest::Get {
                    id: RequestId::new(7),
                    vault: vault.clone(),
                },
            ),
            (
                "id: 8 put { vault: \"family.kdbx\" body_bytes: 12 }".to_owned(),
                ClientRequest::Put {
                    id: RequestId::new(8),
                    vault: vault.clone(),
                    expected_sha256: None,
                    body_bytes: BodyBytes::MIN,
                },
            ),
            (
                format!(
                    "id: 9 put {{ vault: \"family.kdbx\" expected_sha256: {hash_lit} body_bytes: 67108864 }}"
                ),
                ClientRequest::Put {
                    id: RequestId::new(9),
                    vault: vault.clone(),
                    expected_sha256: Some(hash),
                    body_bytes: BodyBytes::MAX,
                },
            ),
            (
                "id: 10 subscribe { vault: \"family.kdbx\" }".to_owned(),
                ClientRequest::Subscribe {
                    id: RequestId::new(10),
                    vault: vault.clone(),
                },
            ),
            (
                "id: 11 unsubscribe { vault: \"family.kdbx\" }".to_owned(),
                ClientRequest::Unsubscribe {
                    id: RequestId::new(11),
                    vault,
                },
            ),
        ];

        for (text_proto, expected) in client_cases {
            let protoc_bytes = protoc_encode("ClientFrame", &text_proto);
            let decoded = decode_client_request_payload(&protoc_bytes).unwrap();
            assert_eq!(decoded, expected);
            let prost_bytes = encode_client_request_payload(&expected).unwrap();
            assert_eq!(prost_bytes, protoc_bytes);
        }
    }

    #[test]
    fn protoc_and_prost_are_byte_identical_for_server_ok_responses() {
        let hash = VaultHash::parse_hex(
            "deadbeef0123456789abcdef0123456789abcdef0123456789abcdefcafebabe",
        )
        .unwrap();
        let hash_lit = proto_bytes_literal(hash.as_bytes());

        let server_cases: Vec<(String, ServerMessage)> = vec![
            (
                "id: 1 hello_ok { protocol_version: 1 server_version: \"syncd/1.0\" max_vault_bytes: 67108864 features: \"subscribe\" }".to_owned(),
                ServerMessage::HelloOk {
                    id: RequestId::new(1),
                    v: PROTOCOL_VERSION,
                    server_version: "syncd/1.0".to_owned(),
                    max_vault_bytes: BodyBytes::MAX,
                    features: vec!["subscribe".to_owned()],
                },
            ),
            (
                "id: 0 pong {}".to_owned(),
                ServerMessage::Pong {
                    id: RequestId::new(0),
                },
            ),
            (
                "id: 2 stat_ok { stat {} }".to_owned(),
                ServerMessage::StatOk {
                    id: RequestId::new(2),
                    stat: VaultStat::Missing,
                },
            ),
            (
                format!(
                    "id: 3 stat_ok {{ stat {{ exists: true sha256: {hash_lit} size: 4096 mtime: 1766700000 }} }}"
                ),
                ServerMessage::StatOk {
                    id: RequestId::new(3),
                    stat: VaultStat::Present {
                        sha256: hash,
                        size: 4096,
                        mtime: 1_766_700_000,
                    },
                },
            ),
            (
                "id: 4 unsubscribe_ok {}".to_owned(),
                ServerMessage::UnsubscribeOk {
                    id: RequestId::new(4),
                },
            ),
            (
                format!(
                    "id: 5 get_ok {{ sha256: {hash_lit} size: 2048 mtime: -5 body_bytes: 2048 }}"
                ),
                ServerMessage::GetOk {
                    id: RequestId::new(5),
                    sha256: hash,
                    mtime: -5,
                    body_bytes: BodyBytes::new(2048).unwrap(),
                },
            ),
        ];

        for (text_proto, expected) in server_cases {
            let protoc_bytes = protoc_encode("ServerFrame", &text_proto);
            let decoded = decode_server_message_payload(&protoc_bytes).unwrap();
            assert_eq!(decoded, expected);
            let prost_bytes = encode_server_message_payload(&expected).unwrap();
            assert_eq!(prost_bytes, protoc_bytes);
        }
    }

    fn assert_server_protoc_cases(cases: Vec<(String, ServerMessage)>) {
        for (text_proto, expected) in cases {
            let protoc_bytes = protoc_encode("ServerFrame", &text_proto);
            let decoded = decode_server_message_payload(&protoc_bytes).unwrap();
            assert_eq!(decoded, expected);
            let prost_bytes = encode_server_message_payload(&expected).unwrap();
            assert_eq!(prost_bytes, protoc_bytes);
        }
    }

    #[test]
    fn protoc_and_prost_are_byte_identical_for_server_errors() {
        let hash = VaultHash::parse_hex(
            "deadbeef0123456789abcdef0123456789abcdef0123456789abcdefcafebabe",
        )
        .unwrap();
        let hash_lit = proto_bytes_literal(hash.as_bytes());

        let mut cases: Vec<(String, ServerMessage)> = [
            (
                None,
                "ERROR_CODE_BAD_REQUEST",
                ErrorCode::BadRequest,
                "bad request",
            ),
            (
                Some(1),
                "ERROR_CODE_UNSUPPORTED_VERSION",
                ErrorCode::UnsupportedVersion,
                "bad ver",
            ),
            (
                Some(2),
                "ERROR_CODE_INVALID_VAULT_NAME",
                ErrorCode::InvalidVaultName,
                "bad name",
            ),
            (
                Some(3),
                "ERROR_CODE_NOT_FOUND",
                ErrorCode::NotFound,
                "missing",
            ),
            (
                Some(4),
                "ERROR_CODE_TOO_LARGE",
                ErrorCode::TooLarge,
                "too large",
            ),
            (
                Some(5),
                "ERROR_CODE_INVALID_KDBX",
                ErrorCode::InvalidKdbx,
                "bad kdbx",
            ),
            (
                Some(7),
                "ERROR_CODE_INTERNAL_ERROR",
                ErrorCode::InternalError,
                "internal",
            ),
        ]
        .into_iter()
        .map(|(id, proto_code, code, msg)| {
            let id_part = id.map_or_else(String::new, |n| format!("id: {n} "));
            (
                format!("{id_part}error {{ code: {proto_code} message: \"{msg}\" }}"),
                ServerMessage::Error {
                    id: id.map(RequestId::new),
                    error: code,
                    message: msg.to_owned(),
                    current: None,
                },
            )
        })
        .collect();

        cases.push((
            format!(
                "id: 6 error {{ code: ERROR_CODE_CONFLICT message: \"conflict\" current {{ exists: true sha256: {hash_lit} size: 99 mtime: 1234 }} }}"
            ),
            ServerMessage::Error {
                id: Some(RequestId::new(6)),
                error: ErrorCode::Conflict,
                message: "conflict".to_owned(),
                current: Some(VaultStat::Present {
                    sha256: hash,
                    size: 99,
                    mtime: 1234,
                }),
            },
        ));

        assert_server_protoc_cases(cases);
    }

    #[test]
    fn protoc_and_prost_are_byte_identical_for_server_events() {
        let hash = VaultHash::parse_hex(
            "deadbeef0123456789abcdef0123456789abcdef0123456789abcdefcafebabe",
        )
        .unwrap();
        let hash_lit = proto_bytes_literal(hash.as_bytes());
        let vault = VaultName::parse("family.kdbx").unwrap();

        let cases = vec![
            (
                format!(
                    "changed {{ vault: \"family.kdbx\" stat {{ exists: true sha256: {hash_lit} size: 4096 mtime: 1766700100 }} }}"
                ),
                ServerMessage::Changed {
                    vault: vault.clone(),
                    stat: VaultStat::Present {
                        sha256: hash,
                        size: 4096,
                        mtime: 1_766_700_100,
                    },
                },
            ),
            (
                "changed { vault: \"family.kdbx\" stat {} }".to_owned(),
                ServerMessage::Changed {
                    vault,
                    stat: VaultStat::Missing,
                },
            ),
            ("heartbeat {}".to_owned(), ServerMessage::Heartbeat),
        ];

        assert_server_protoc_cases(cases);
    }
}

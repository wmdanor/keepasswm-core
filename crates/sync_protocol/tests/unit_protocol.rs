#[cfg(test)]
mod tests {
    use keepasswm_core_sync_protocol::{
        BodyBytes, ClientRequest, ErrorCode, KDBX_PRIMARY_SIGNATURE, KDBX_SECONDARY_SIGNATURE_V2,
        KDBX_SECONDARY_SIGNATURE_V3_V4, MAX_ERROR_MESSAGE_BYTES, MAX_FEATURE_NAME_BYTES,
        MAX_FEATURES, MAX_HEADER_BYTES, MAX_SERVER_VERSION_BYTES, MAX_VAULT_BYTES,
        MAX_VAULT_NAME_BYTES, MIN_KDBX_BYTES, PROTOCOL_NAME, PROTOCOL_VERSION, ProtocolError,
        RequestId, ServerMessage, VaultHash, VaultName, VaultStat, encode_client_request_line,
        encode_server_message_line, parse_client_request_line, parse_server_message_line,
        validate_kdbx_header,
    };

    const HASH_A: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn constants_have_exact_spec_values() {
        assert_eq!(PROTOCOL_NAME, "kpwm-sync-v1");
        assert_eq!(PROTOCOL_VERSION, 1);
        assert_eq!(MAX_HEADER_BYTES, 16_384);
        assert_eq!(MIN_KDBX_BYTES, 12);
        assert_eq!(MAX_VAULT_BYTES, 67_108_864);
        assert_eq!(MAX_VAULT_NAME_BYTES, 128);
        assert_eq!(MAX_SERVER_VERSION_BYTES, 64);
        assert_eq!(MAX_FEATURES, 32);
        assert_eq!(MAX_FEATURE_NAME_BYTES, 64);
        assert_eq!(MAX_ERROR_MESSAGE_BYTES, 256);
        assert_eq!(KDBX_PRIMARY_SIGNATURE, [0x03, 0xD9, 0xA2, 0x9A]);
        assert_eq!(KDBX_SECONDARY_SIGNATURE_V3_V4, [0x67, 0xFB, 0x4B, 0xB5]);
        assert_eq!(KDBX_SECONDARY_SIGNATURE_V2, [0x66, 0xFB, 0x4B, 0xB5]);
    }

    #[test]
    fn request_id_display_and_u64_boundaries() {
        for raw in [0_u64, 1, 9_007_199_254_740_991, u64::MAX] {
            let id = RequestId::new(raw);
            assert_eq!(id.get(), raw);
            assert_eq!(id.to_string(), raw.to_string());
            let req = ClientRequest::Ping { id };
            let wire = encode_client_request_line(&req).unwrap();
            assert_eq!(parse_client_request_line(&wire).unwrap(), req);
        }
    }

    #[test]
    fn vault_name_boundaries_accessors_display_and_serde() {
        let min_name = VaultName::parse("0.kdbx").unwrap();
        assert_eq!(min_name.as_str(), "0.kdbx");
        assert_eq!(min_name.to_string(), "0.kdbx");

        let exact_max_raw = format!("{}.kdbx", "Z".repeat(MAX_VAULT_NAME_BYTES - 5));
        assert_eq!(exact_max_raw.len(), MAX_VAULT_NAME_BYTES);
        let max_name = VaultName::parse(&exact_max_raw).unwrap();
        assert_eq!(max_name.as_str(), exact_max_raw);

        let over_max_raw = format!("{}.kdbx", "Z".repeat(MAX_VAULT_NAME_BYTES - 4));
        assert_eq!(over_max_raw.len(), MAX_VAULT_NAME_BYTES + 1);
        assert_eq!(
            VaultName::parse(&over_max_raw),
            Err(ProtocolError::InvalidVaultName)
        );

        let json = serde_json::to_string(&min_name).unwrap();
        assert_eq!(json, r#""0.kdbx""#);
        let de: VaultName = serde_json::from_str(&json).unwrap();
        assert_eq!(de, min_name);

        let bad_err = serde_json::from_str::<VaultName>(r#""../evil.kdbx""#).unwrap_err();
        assert!(bad_err.to_string().contains("invalid vault name"));
    }

    #[test]
    fn vault_hash_bytes_hex_display_and_serde() {
        let hash = VaultHash::parse_hex(HASH_A).unwrap();
        assert_eq!(hash.to_hex_string(), HASH_A);
        assert_eq!(hash.to_string(), HASH_A);
        let raw_bytes = *hash.as_bytes();
        assert_eq!(raw_bytes[0], 0x01);
        assert_eq!(raw_bytes[1], 0x23);
        assert_eq!(raw_bytes[7], 0xEF);
        assert_eq!(VaultHash::from_bytes(raw_bytes), hash);

        let json = serde_json::to_string(&hash).unwrap();
        assert_eq!(json, format!(r#""{HASH_A}""#));
        let de: VaultHash = serde_json::from_str(&json).unwrap();
        assert_eq!(de, hash);

        assert!(serde_json::from_str::<VaultHash>(r#""abc""#).is_err());
        assert_eq!(
            VaultHash::parse_hex(
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde:"
            ),
            Err(ProtocolError::InvalidVaultHash)
        );
    }

    #[test]
    fn body_bytes_boundaries_and_serde() {
        assert_eq!(BodyBytes::MIN.get(), MIN_KDBX_BYTES);
        assert_eq!(BodyBytes::MAX.get(), MAX_VAULT_BYTES);
        assert_eq!(BodyBytes::new(0), Err(ProtocolError::BodyTooSmall));
        assert_eq!(
            BodyBytes::new(MIN_KDBX_BYTES - 1),
            Err(ProtocolError::BodyTooSmall)
        );
        assert_eq!(BodyBytes::new(MIN_KDBX_BYTES), Ok(BodyBytes::MIN));
        assert_eq!(BodyBytes::new(MAX_VAULT_BYTES), Ok(BodyBytes::MAX));
        assert_eq!(
            BodyBytes::new(MAX_VAULT_BYTES + 1),
            Err(ProtocolError::BodyTooLarge)
        );

        assert_eq!(serde_json::to_string(&BodyBytes::MIN).unwrap(), "12");
        assert_eq!(
            serde_json::from_str::<BodyBytes>("67108864").unwrap(),
            BodyBytes::MAX
        );
        assert!(serde_json::from_str::<BodyBytes>("11").is_err());
        assert!(serde_json::from_str::<BodyBytes>("67108865").is_err());
    }

    #[test]
    fn vault_stat_invariants_accessors_and_direct_serde() {
        let missing = VaultStat::from_parts(false, None, 0, 0).unwrap();
        assert_eq!(missing, VaultStat::Missing);
        assert!(!missing.exists());
        assert_eq!(missing.sha256(), None);
        assert_eq!(missing.size(), 0);
        assert_eq!(missing.mtime(), 0);

        let hash = VaultHash::parse_hex(HASH_A).unwrap();
        let present = VaultStat::from_parts(true, Some(hash), 4096, -42).unwrap();
        assert!(present.exists());
        assert_eq!(present.sha256(), Some(hash));
        assert_eq!(present.size(), 4096);
        assert_eq!(present.mtime(), -42);

        // Invariant violations
        assert_eq!(
            VaultStat::from_parts(false, Some(hash), 0, 0),
            Err(ProtocolError::InvalidVaultStat)
        );
        assert_eq!(
            VaultStat::from_parts(false, None, 1, 0),
            Err(ProtocolError::InvalidVaultStat)
        );
        assert_eq!(
            VaultStat::from_parts(false, None, 0, -1),
            Err(ProtocolError::InvalidVaultStat)
        );
        assert_eq!(
            VaultStat::from_parts(true, None, 100, 100),
            Err(ProtocolError::InvalidVaultStat)
        );

        // Direct serde round-trip and rejection of positional arrays / missing keys / invariants
        let missing_json = serde_json::to_string(&missing).unwrap();
        assert_eq!(
            missing_json,
            r#"{"exists":false,"sha256":null,"size":0,"mtime":0}"#
        );
        assert_eq!(
            serde_json::from_str::<VaultStat>(&missing_json).unwrap(),
            missing
        );
        let present_json = serde_json::to_string(&present).unwrap();
        assert_eq!(
            serde_json::from_str::<VaultStat>(&present_json).unwrap(),
            present
        );
        assert!(serde_json::from_str::<VaultStat>("[false,null,0,0]").is_err());
        assert!(
            serde_json::from_str::<VaultStat>(r#"{"exists":false,"size":0,"mtime":0}"#).is_err()
        );
        assert!(
            serde_json::from_str::<VaultStat>(
                r#"{"exists":true,"sha256":null,"size":10,"mtime":1}"#
            )
            .is_err()
        );
    }

    #[test]
    fn exact_max_header_bytes_boundary_succeeds_on_client_and_server() {
        let client_prefix = r#"{"op":"ping","id":1"#;
        let suffix = "}\n";
        let pad_len = MAX_HEADER_BYTES
            .checked_sub(client_prefix.len())
            .and_then(|n| n.checked_sub(suffix.len()))
            .unwrap();
        let mut client_line = Vec::with_capacity(MAX_HEADER_BYTES);
        client_line.extend_from_slice(client_prefix.as_bytes());
        client_line.resize(client_line.len().checked_add(pad_len).unwrap(), b' ');
        client_line.extend_from_slice(suffix.as_bytes());
        assert_eq!(client_line.len(), MAX_HEADER_BYTES);
        assert_eq!(
            parse_client_request_line(&client_line),
            Ok(ClientRequest::Ping {
                id: RequestId::new(1)
            })
        );

        let server_prefix = r#"{"event":"heartbeat""#;
        let server_pad = MAX_HEADER_BYTES
            .checked_sub(server_prefix.len())
            .and_then(|n| n.checked_sub(suffix.len()))
            .unwrap();
        let mut server_line = Vec::with_capacity(MAX_HEADER_BYTES);
        server_line.extend_from_slice(server_prefix.as_bytes());
        server_line.resize(server_line.len().checked_add(server_pad).unwrap(), b' ');
        server_line.extend_from_slice(suffix.as_bytes());
        assert_eq!(server_line.len(), MAX_HEADER_BYTES);
        assert_eq!(
            parse_server_message_line(&server_line),
            Ok(ServerMessage::Heartbeat)
        );
    }

    #[test]
    fn hello_ok_encode_validates_version_server_version_and_features() {
        let hello_ok = ServerMessage::HelloOk {
            id: RequestId::new(1),
            v: PROTOCOL_VERSION,
            server_version: "a".repeat(MAX_SERVER_VERSION_BYTES),
            max_vault_bytes: BodyBytes::MAX,
            features: (0..MAX_FEATURES)
                .map(|i| format!("f{i:02}-{}", "a".repeat(MAX_FEATURE_NAME_BYTES - 4)))
                .collect(),
        };
        assert_eq!(hello_ok.id(), Some(RequestId::new(1)));
        assert_eq!(hello_ok.body_bytes(), None);
        assert!(!hello_ok.is_event());
        let wire = encode_server_message_line(&hello_ok).unwrap();
        assert_eq!(parse_server_message_line(&wire).unwrap(), hello_ok);

        let bad_v = ServerMessage::HelloOk {
            id: RequestId::new(1),
            v: 2,
            server_version: "syncd/0.1".to_owned(),
            max_vault_bytes: BodyBytes::MAX,
            features: vec![],
        };
        assert_eq!(
            encode_server_message_line(&bad_v),
            Err(ProtocolError::UnsupportedVersion)
        );

        for bad_ver in [
            String::new(),
            "x".repeat(MAX_SERVER_VERSION_BYTES + 1),
            " syncd".to_owned(),
            "syncd ".to_owned(),
            "syncd\x7f".to_owned(),
            "syncd\x1f".to_owned(),
            "syncd\u{0080}".to_owned(),
        ] {
            let msg = ServerMessage::HelloOk {
                id: RequestId::new(1),
                v: 1,
                server_version: bad_ver,
                max_vault_bytes: BodyBytes::MAX,
                features: vec![],
            };
            assert_eq!(
                encode_server_message_line(&msg),
                Err(ProtocolError::InvalidServerVersion)
            );
        }

        let ok_ver = ServerMessage::HelloOk {
            id: RequestId::new(1),
            v: 1,
            server_version: "syncd ~0.1!".to_owned(),
            max_vault_bytes: BodyBytes::MIN,
            features: vec!["0_a-b.c".to_owned()],
        };
        let ok_wire = encode_server_message_line(&ok_ver).unwrap();
        assert_eq!(parse_server_message_line(&ok_wire).unwrap(), ok_ver);

        let too_many_features: Vec<String> = (0..=MAX_FEATURES).map(|i| format!("f{i}")).collect();
        for bad_features in [
            too_many_features,
            vec![String::new()],
            vec!["a".repeat(MAX_FEATURE_NAME_BYTES + 1)],
            vec!["-bad".to_owned()],
            vec!["_bad".to_owned()],
            vec![".bad".to_owned()],
            vec!["Bad".to_owned()],
            vec!["bad/name".to_owned()],
            vec!["dup".to_owned(), "dup".to_owned()],
        ] {
            let msg = ServerMessage::HelloOk {
                id: RequestId::new(1),
                v: 1,
                server_version: "syncd/0.1".to_owned(),
                max_vault_bytes: BodyBytes::MAX,
                features: bad_features,
            };
            assert_eq!(
                encode_server_message_line(&msg),
                Err(ProtocolError::InvalidFeatureList)
            );
        }
    }

    #[test]
    fn server_error_and_accessors_validate_invariants() {
        let hash = VaultHash::parse_hex(HASH_A).unwrap();
        let vault = VaultName::parse("personal.kdbx").unwrap();

        let max_err_msg = ServerMessage::Error {
            id: Some(RequestId::new(2)),
            error: ErrorCode::BadRequest,
            message: "e".repeat(MAX_ERROR_MESSAGE_BYTES),
            current: None,
        };
        assert_eq!(max_err_msg.id(), Some(RequestId::new(2)));
        assert_eq!(max_err_msg.body_bytes(), None);
        assert!(!max_err_msg.is_event());
        let err_wire = encode_server_message_line(&max_err_msg).unwrap();
        assert_eq!(parse_server_message_line(&err_wire).unwrap(), max_err_msg);

        for bad_msg in [
            String::new(),
            "e".repeat(MAX_ERROR_MESSAGE_BYTES + 1),
            "   ".to_owned(),
            " leading".to_owned(),
            "trailing ".to_owned(),
            "bad\nline".to_owned(),
            "bad\u{0000}nul".to_owned(),
            "bad\u{007f}del".to_owned(),
            "bad\u{0085}nel".to_owned(),
            "bad\u{202e}bidi".to_owned(),
            "bad\u{2028}sep".to_owned(),
        ] {
            let msg = ServerMessage::Error {
                id: None,
                error: ErrorCode::BadRequest,
                message: bad_msg,
                current: None,
            };
            assert_eq!(
                encode_server_message_line(&msg),
                Err(ProtocolError::InvalidErrorMessage)
            );
        }

        assert_eq!(
            encode_server_message_line(&ServerMessage::Error {
                id: Some(RequestId::new(3)),
                error: ErrorCode::Conflict,
                message: "conflict".to_owned(),
                current: None,
            }),
            Err(ProtocolError::InvalidErrorPayload)
        );
        assert_eq!(
            encode_server_message_line(&ServerMessage::Error {
                id: Some(RequestId::new(3)),
                error: ErrorCode::NotFound,
                message: "missing".to_owned(),
                current: Some(VaultStat::Missing),
            }),
            Err(ProtocolError::InvalidErrorPayload)
        );

        let get_ok = ServerMessage::GetOk {
            id: RequestId::new(4),
            sha256: hash,
            mtime: 123,
            body_bytes: BodyBytes::MIN,
        };
        assert_eq!(get_ok.id(), Some(RequestId::new(4)));
        assert_eq!(get_ok.body_bytes(), Some(BodyBytes::MIN));
        assert!(!get_ok.is_event());

        let pong = ServerMessage::Pong {
            id: RequestId::new(5),
        };
        assert_eq!(pong.id(), Some(RequestId::new(5)));
        assert_eq!(pong.body_bytes(), None);
        assert!(!pong.is_event());

        let stat_ok = ServerMessage::StatOk {
            id: RequestId::new(6),
            stat: VaultStat::Missing,
        };
        assert_eq!(stat_ok.id(), Some(RequestId::new(6)));
        assert_eq!(stat_ok.body_bytes(), None);
        assert!(!stat_ok.is_event());

        let unsub_ok = ServerMessage::UnsubscribeOk {
            id: RequestId::new(7),
        };
        assert_eq!(unsub_ok.id(), Some(RequestId::new(7)));
        assert_eq!(unsub_ok.body_bytes(), None);
        assert!(!unsub_ok.is_event());

        let changed = ServerMessage::Changed {
            vault,
            stat: VaultStat::Missing,
        };
        assert_eq!(changed.id(), None);
        assert_eq!(changed.body_bytes(), None);
        assert!(changed.is_event());

        assert_eq!(ServerMessage::Heartbeat.id(), None);
        assert_eq!(ServerMessage::Heartbeat.body_bytes(), None);
        assert!(ServerMessage::Heartbeat.is_event());
    }

    #[test]
    fn server_error_rejects_null_current_on_conflict_and_non_conflict() {
        let conflict_null =
            b"{\"id\":1,\"ok\":false,\"error\":\"conflict\",\"message\":\"c\",\"current\":null}\n";
        assert_eq!(
            parse_server_message_line(conflict_null),
            Err(ProtocolError::InvalidErrorPayload)
        );

        let non_conflict_null =
            b"{\"id\":1,\"ok\":false,\"error\":\"not_found\",\"message\":\"n\",\"current\":null}\n";
        assert_eq!(
            parse_server_message_line(non_conflict_null),
            Err(ProtocolError::InvalidErrorPayload)
        );
    }

    #[test]
    fn error_codes_format_as_canonical_snake_case() {
        let all_error_codes = [
            (ErrorCode::BadRequest, "bad_request"),
            (ErrorCode::UnsupportedVersion, "unsupported_version"),
            (ErrorCode::InvalidVaultName, "invalid_vault_name"),
            (ErrorCode::NotFound, "not_found"),
            (ErrorCode::TooLarge, "too_large"),
            (ErrorCode::InvalidKdbx, "invalid_kdbx"),
            (ErrorCode::Conflict, "conflict"),
            (ErrorCode::InternalError, "internal_error"),
        ];
        for (code, expected) in all_error_codes {
            assert_eq!(code.as_str(), expected);
            assert_eq!(code.to_string(), expected);
        }
    }

    const ALL_PROTOCOL_ERRORS: &[(ProtocolError, &str, ErrorCode)] = &[
        (
            ProtocolError::HeaderTooLarge,
            "header_too_large",
            ErrorCode::BadRequest,
        ),
        (
            ProtocolError::InvalidFraming,
            "invalid_framing",
            ErrorCode::BadRequest,
        ),
        (
            ProtocolError::InvalidUtf8,
            "invalid_utf8",
            ErrorCode::BadRequest,
        ),
        (
            ProtocolError::DuplicateKey,
            "duplicate_key",
            ErrorCode::BadRequest,
        ),
        (
            ProtocolError::InvalidJson,
            "invalid_json",
            ErrorCode::BadRequest,
        ),
        (
            ProtocolError::UnknownOperation,
            "unknown_operation",
            ErrorCode::BadRequest,
        ),
        (
            ProtocolError::UnknownMessageKind,
            "unknown_message_kind",
            ErrorCode::BadRequest,
        ),
        (
            ProtocolError::UnsupportedVersion,
            "unsupported_version",
            ErrorCode::UnsupportedVersion,
        ),
        (
            ProtocolError::InvalidVaultName,
            "invalid_vault_name",
            ErrorCode::InvalidVaultName,
        ),
        (
            ProtocolError::InvalidVaultHash,
            "invalid_vault_hash",
            ErrorCode::BadRequest,
        ),
        (
            ProtocolError::BodyTooSmall,
            "body_too_small",
            ErrorCode::InvalidKdbx,
        ),
        (
            ProtocolError::BodyTooLarge,
            "body_too_large",
            ErrorCode::TooLarge,
        ),
        (
            ProtocolError::InconsistentBodySize,
            "inconsistent_body_size",
            ErrorCode::BadRequest,
        ),
        (
            ProtocolError::InvalidVaultStat,
            "invalid_vault_stat",
            ErrorCode::BadRequest,
        ),
        (
            ProtocolError::InvalidKdbxHeader,
            "invalid_kdbx_header",
            ErrorCode::InvalidKdbx,
        ),
        (
            ProtocolError::InvalidServerVersion,
            "invalid_server_version",
            ErrorCode::BadRequest,
        ),
        (
            ProtocolError::InvalidFeatureList,
            "invalid_feature_list",
            ErrorCode::BadRequest,
        ),
        (
            ProtocolError::InvalidErrorMessage,
            "invalid_error_message",
            ErrorCode::BadRequest,
        ),
        (
            ProtocolError::InvalidErrorPayload,
            "invalid_error_payload",
            ErrorCode::BadRequest,
        ),
    ];

    #[test]
    fn protocol_errors_have_distinct_static_displays_and_code_mappings() {
        let mut displays = std::collections::BTreeSet::new();
        for &(err, slug, expected_code) in ALL_PROTOCOL_ERRORS {
            assert_eq!(err.as_str(), slug);
            assert_eq!(err.to_error_code(), expected_code);
            let display = err.to_string();
            assert_ne!(display, "");
            assert!(
                displays.insert(display),
                "duplicate Display message for {err:?}"
            );
        }
    }

    #[test]
    fn kdbx_header_direct_edge_checks() {
        let mut valid_v4 = [0_u8; 12];
        valid_v4[0..4].copy_from_slice(&KDBX_PRIMARY_SIGNATURE);
        valid_v4[4..8].copy_from_slice(&KDBX_SECONDARY_SIGNATURE_V3_V4);
        assert_eq!(validate_kdbx_header(&valid_v4), Ok(()));

        let mut valid_v2 = valid_v4;
        valid_v2[4..8].copy_from_slice(&KDBX_SECONDARY_SIGNATURE_V2);
        assert_eq!(validate_kdbx_header(&valid_v2), Ok(()));

        assert_eq!(
            validate_kdbx_header(&valid_v4[..11]),
            Err(ProtocolError::InvalidKdbxHeader)
        );
    }

    #[test]
    fn client_request_rejects_invalid_vault_across_all_vault_ops() {
        for op in ["stat", "get", "subscribe", "unsubscribe"] {
            let line = format!("{{\"op\":\"{op}\",\"id\":1,\"vault\":\"../secret.kdbx\"}}\n");
            assert_eq!(
                parse_client_request_line(line.as_bytes()),
                Err(ProtocolError::InvalidVaultName),
                "op {op} should reject traversal vault name"
            );
        }
    }

    #[test]
    fn server_get_ok_and_stat_reject_invalid_hashes() {
        let bad_get = b"{\"id\":1,\"ok\":true,\"type\":\"get\",\"sha256\":\"BAD\",\"size\":12,\"mtime\":0,\"body_bytes\":12}\n";
        assert_eq!(
            parse_server_message_line(bad_get),
            Err(ProtocolError::InvalidVaultHash)
        );

        let bad_stat = b"{\"id\":1,\"ok\":true,\"type\":\"stat\",\"stat\":{\"exists\":true,\"sha256\":\"BAD\",\"size\":12,\"mtime\":0}}\n";
        assert_eq!(
            parse_server_message_line(bad_stat),
            Err(ProtocolError::InvalidVaultHash)
        );
    }

    #[test]
    fn client_and_server_reject_all_control_bytes_boundary() {
        for byte in 0x00_u8..=0x1F_u8 {
            let mut client_line = b"{\"op\":\"ping\",\"id\":1}".to_vec();
            client_line.push(byte);
            client_line.push(b'\n');
            assert_eq!(
                parse_client_request_line(&client_line),
                Err(ProtocolError::InvalidFraming),
                "client control byte 0x{byte:02x} must be rejected"
            );

            let mut server_line = b"{\"event\":\"heartbeat\"}".to_vec();
            server_line.push(byte);
            server_line.push(b'\n');
            assert_eq!(
                parse_server_message_line(&server_line),
                Err(ProtocolError::InvalidFraming),
                "server control byte 0x{byte:02x} must be rejected"
            );
        }
        // Space 0x20 IS allowed as JSON whitespace
        assert!(parse_client_request_line(b"{\"op\":\"ping\",\"id\":1} \n").is_ok());
        assert!(parse_server_message_line(b"{\"event\":\"heartbeat\"} \n").is_ok());
        // DEL 0x7F is rejected
        assert_eq!(
            parse_client_request_line(b"{\"op\":\"ping\",\"id\":1}\x7f\n"),
            Err(ProtocolError::InvalidFraming)
        );
        assert_eq!(
            parse_server_message_line(b"{\"event\":\"heartbeat\"}\x7f\n"),
            Err(ProtocolError::InvalidFraming)
        );
    }
}

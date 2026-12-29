#[cfg(test)]
mod tests {
    use keepasswm_core_sync_protocol::{
        BodyBytes, ClientRequest, ErrorCode, FRAME_PREFIX_LEN, KDBX_PRIMARY_SIGNATURE,
        KDBX_SECONDARY_SIGNATURE_V2, KDBX_SECONDARY_SIGNATURE_V3_V4, MAX_ERROR_MESSAGE_BYTES,
        MAX_FEATURE_NAME_BYTES, MAX_FEATURES, MAX_HEADER_BYTES, MAX_SERVER_VERSION_BYTES,
        MAX_VAULT_BYTES, MAX_VAULT_NAME_BYTES, MIN_KDBX_BYTES, PROTOCOL_NAME, PROTOCOL_VERSION,
        ProtocolError, RequestId, ServerMessage, VaultHash, VaultName, VaultStat,
        decode_client_request, decode_client_request_payload, decode_frame_prefix,
        decode_server_message, decode_server_message_payload, encode_client_request,
        encode_client_request_payload, encode_frame_prefix, encode_server_message,
        encode_server_message_payload, validate_kdbx_header,
    };

    const HASH_A: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn encode_varint(mut value: usize, out: &mut Vec<u8>) {
        loop {
            let mut byte = u8::try_from(value & 0x7F).unwrap();
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                break;
            }
        }
    }

    fn pad_payload_with_unknown_field_to_exact_len(base: &[u8], target_len: usize) -> Vec<u8> {
        // Unknown field 999, wire type 2 (length-delimited): tag = (999 << 3) | 2 = 7994 (2-byte varint).
        let mut tag = Vec::new();
        encode_varint((999 << 3) | 2, &mut tag);
        // Compute data length such that base.len() + tag.len() + varint_len(data_len) + data_len == target_len.
        let remaining = target_len
            .checked_sub(base.len().checked_add(tag.len()).unwrap())
            .unwrap();
        let mut data_len = remaining.saturating_sub(2);
        loop {
            let mut len_bytes = Vec::new();
            encode_varint(data_len, &mut len_bytes);
            let total = base
                .len()
                .checked_add(tag.len())
                .and_then(|n| n.checked_add(len_bytes.len()))
                .and_then(|n| n.checked_add(data_len))
                .unwrap();
            if total == target_len {
                let mut out = Vec::with_capacity(target_len);
                out.extend_from_slice(base);
                out.extend_from_slice(&tag);
                out.extend_from_slice(&len_bytes);
                out.resize(target_len, 0x41);
                assert_eq!(out.len(), target_len);
                return out;
            }
            data_len = data_len.checked_sub(1).unwrap();
        }
    }

    #[test]
    fn constants_have_exact_spec_values() {
        assert_eq!(PROTOCOL_NAME, "kpwm-sync-v1");
        assert_eq!(PROTOCOL_VERSION, 1);
        assert_eq!(FRAME_PREFIX_LEN, 4);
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
    fn frame_prefix_boundaries_and_endianness() {
        assert_eq!(encode_frame_prefix(0), Err(ProtocolError::InvalidFraming));
        assert_eq!(encode_frame_prefix(1), Ok([0x00, 0x00, 0x00, 0x01]));
        assert_eq!(encode_frame_prefix(0x0102), Ok([0x00, 0x00, 0x01, 0x02]));
        assert_eq!(
            encode_frame_prefix(MAX_HEADER_BYTES),
            Ok([0x00, 0x00, 0x40, 0x00])
        );
        assert_eq!(
            encode_frame_prefix(MAX_HEADER_BYTES + 1),
            Err(ProtocolError::HeaderTooLarge)
        );
        assert_eq!(
            encode_frame_prefix(usize::MAX),
            Err(ProtocolError::HeaderTooLarge)
        );

        assert_eq!(
            decode_frame_prefix([0x00, 0x00, 0x00, 0x00]),
            Err(ProtocolError::InvalidFraming)
        );
        assert_eq!(decode_frame_prefix([0x00, 0x00, 0x00, 0x01]), Ok(1));
        assert_eq!(decode_frame_prefix([0x00, 0x00, 0x01, 0x02]), Ok(0x0102));
        assert_eq!(
            decode_frame_prefix([0x00, 0x00, 0x40, 0x00]),
            Ok(MAX_HEADER_BYTES)
        );
        assert_eq!(
            decode_frame_prefix([0x00, 0x00, 0x40, 0x01]),
            Err(ProtocolError::HeaderTooLarge)
        );
        assert_eq!(
            decode_frame_prefix([0xFF, 0xFF, 0xFF, 0xFF]),
            Err(ProtocolError::HeaderTooLarge)
        );
    }

    #[test]
    fn request_id_display_and_u64_boundaries() {
        for raw in [0_u64, 1, 9_007_199_254_740_991, u64::MAX] {
            let id = RequestId::new(raw);
            assert_eq!(id.get(), raw);
            assert_eq!(id.to_string(), raw.to_string());
            let req = ClientRequest::Ping { id };
            let framed = encode_client_request(&req).unwrap();
            assert_eq!(decode_client_request(&framed).unwrap(), req);
            let payload = encode_client_request_payload(&req).unwrap();
            assert_eq!(decode_client_request_payload(&payload).unwrap(), req);
            assert_eq!(&framed[FRAME_PREFIX_LEN..], payload.as_slice());
        }
    }

    #[test]
    fn vault_name_boundaries_accessors_and_display() {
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
    }

    #[test]
    fn vault_hash_bytes_slice_hex_and_display() {
        let hash = VaultHash::parse_hex(HASH_A).unwrap();
        assert_eq!(hash.to_hex_string(), HASH_A);
        assert_eq!(hash.to_string(), HASH_A);
        let raw_bytes = *hash.as_bytes();
        assert_eq!(raw_bytes[0], 0x01);
        assert_eq!(raw_bytes[1], 0x23);
        assert_eq!(raw_bytes[7], 0xEF);
        assert_eq!(VaultHash::from_bytes(raw_bytes), hash);
        assert_eq!(VaultHash::from_slice(&raw_bytes), Ok(hash));

        assert_eq!(
            VaultHash::from_slice(&[]),
            Err(ProtocolError::InvalidVaultHash)
        );
        assert_eq!(
            VaultHash::from_slice(&raw_bytes[..31]),
            Err(ProtocolError::InvalidVaultHash)
        );
        let mut long_bytes = raw_bytes.to_vec();
        long_bytes.push(0);
        assert_eq!(
            VaultHash::from_slice(&long_bytes),
            Err(ProtocolError::InvalidVaultHash)
        );

        assert_eq!(
            VaultHash::parse_hex(
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde:"
            ),
            Err(ProtocolError::InvalidVaultHash)
        );
    }

    #[test]
    fn body_bytes_boundaries() {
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
    }

    #[test]
    fn vault_stat_invariants_and_accessors() {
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
    }

    #[test]
    fn exact_max_header_bytes_boundary_succeeds_and_plus_one_fails() {
        let ping_base = encode_client_request_payload(&ClientRequest::Ping {
            id: RequestId::new(1),
        })
        .unwrap();
        let client_exact =
            pad_payload_with_unknown_field_to_exact_len(&ping_base, MAX_HEADER_BYTES);
        assert_eq!(client_exact.len(), MAX_HEADER_BYTES);
        assert_eq!(
            decode_client_request_payload(&client_exact),
            Ok(ClientRequest::Ping {
                id: RequestId::new(1)
            })
        );
        let mut client_framed = encode_frame_prefix(MAX_HEADER_BYTES).unwrap().to_vec();
        client_framed.extend_from_slice(&client_exact);
        assert_eq!(
            decode_client_request(&client_framed),
            Ok(ClientRequest::Ping {
                id: RequestId::new(1)
            })
        );
        let client_over =
            pad_payload_with_unknown_field_to_exact_len(&ping_base, MAX_HEADER_BYTES + 1);
        assert_eq!(
            decode_client_request_payload(&client_over),
            Err(ProtocolError::HeaderTooLarge)
        );

        let hb_base = encode_server_message_payload(&ServerMessage::Heartbeat).unwrap();
        let server_exact = pad_payload_with_unknown_field_to_exact_len(&hb_base, MAX_HEADER_BYTES);
        assert_eq!(server_exact.len(), MAX_HEADER_BYTES);
        assert_eq!(
            decode_server_message_payload(&server_exact),
            Ok(ServerMessage::Heartbeat)
        );
        let mut server_framed = encode_frame_prefix(MAX_HEADER_BYTES).unwrap().to_vec();
        server_framed.extend_from_slice(&server_exact);
        assert_eq!(
            decode_server_message(&server_framed),
            Ok(ServerMessage::Heartbeat)
        );
        let server_over =
            pad_payload_with_unknown_field_to_exact_len(&hb_base, MAX_HEADER_BYTES + 1);
        assert_eq!(
            decode_server_message_payload(&server_over),
            Err(ProtocolError::HeaderTooLarge)
        );
    }

    #[test]
    fn client_request_accessors_and_round_trips_cover_all_variants() {
        let vault = VaultName::parse("personal.kdbx").unwrap();
        let hash = VaultHash::parse_hex(HASH_A).unwrap();
        let all = [
            ClientRequest::Hello {
                id: RequestId::new(1),
                v: 1,
            },
            ClientRequest::Ping {
                id: RequestId::new(2),
            },
            ClientRequest::Stat {
                id: RequestId::new(3),
                vault: vault.clone(),
            },
            ClientRequest::Get {
                id: RequestId::new(4),
                vault: vault.clone(),
            },
            ClientRequest::Put {
                id: RequestId::new(5),
                vault: vault.clone(),
                expected_sha256: None,
                body_bytes: BodyBytes::MIN,
            },
            ClientRequest::Put {
                id: RequestId::new(6),
                vault: vault.clone(),
                expected_sha256: Some(hash),
                body_bytes: BodyBytes::MAX,
            },
            ClientRequest::Subscribe {
                id: RequestId::new(7),
                vault: vault.clone(),
            },
            ClientRequest::Unsubscribe {
                id: RequestId::new(8),
                vault,
            },
        ];

        for req in &all {
            let framed = encode_client_request(req).unwrap();
            let payload = encode_client_request_payload(req).unwrap();
            assert_eq!(&framed[FRAME_PREFIX_LEN..], payload.as_slice());
            let decoded = decode_client_request(&framed).unwrap();
            assert_eq!(&decoded, req);
            assert_eq!(decoded.id(), req.id());
            assert_eq!(decoded.body_bytes(), req.body_bytes());
        }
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
        let wire = encode_server_message(&hello_ok).unwrap();
        assert_eq!(decode_server_message(&wire).unwrap(), hello_ok);

        let bad_v = ServerMessage::HelloOk {
            id: RequestId::new(1),
            v: 2,
            server_version: "syncd/0.1".to_owned(),
            max_vault_bytes: BodyBytes::MAX,
            features: vec![],
        };
        assert_eq!(
            encode_server_message(&bad_v),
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
                encode_server_message(&msg),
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
        let ok_wire = encode_server_message(&ok_ver).unwrap();
        assert_eq!(decode_server_message(&ok_wire).unwrap(), ok_ver);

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
                encode_server_message(&msg),
                Err(ProtocolError::InvalidFeatureList)
            );
        }
    }

    #[test]
    fn server_error_validates_invariants() {
        let max_err_msg = ServerMessage::Error {
            id: Some(RequestId::new(2)),
            error: ErrorCode::BadRequest,
            message: "e".repeat(MAX_ERROR_MESSAGE_BYTES),
            current: None,
        };
        assert_eq!(max_err_msg.id(), Some(RequestId::new(2)));
        assert_eq!(max_err_msg.body_bytes(), None);
        assert!(!max_err_msg.is_event());
        let err_wire = encode_server_message(&max_err_msg).unwrap();
        assert_eq!(decode_server_message(&err_wire).unwrap(), max_err_msg);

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
                encode_server_message(&msg),
                Err(ProtocolError::InvalidErrorMessage)
            );
        }

        assert_eq!(
            encode_server_message(&ServerMessage::Error {
                id: Some(RequestId::new(3)),
                error: ErrorCode::Conflict,
                message: "conflict".to_owned(),
                current: None,
            }),
            Err(ProtocolError::InvalidErrorPayload)
        );
        for non_conflict in [
            ErrorCode::BadRequest,
            ErrorCode::UnsupportedVersion,
            ErrorCode::InvalidVaultName,
            ErrorCode::NotFound,
            ErrorCode::TooLarge,
            ErrorCode::InvalidKdbx,
            ErrorCode::InternalError,
        ] {
            assert_eq!(
                encode_server_message(&ServerMessage::Error {
                    id: Some(RequestId::new(3)),
                    error: non_conflict,
                    message: "err".to_owned(),
                    current: Some(VaultStat::Missing),
                }),
                Err(ProtocolError::InvalidErrorPayload)
            );
            let ok_err = ServerMessage::Error {
                id: Some(RequestId::new(3)),
                error: non_conflict,
                message: "err".to_owned(),
                current: None,
            };
            let wire = encode_server_message(&ok_err).unwrap();
            assert_eq!(decode_server_message(&wire).unwrap(), ok_err);
        }
    }

    #[test]
    fn server_message_accessors_and_round_trips() {
        let hash = VaultHash::parse_hex(HASH_A).unwrap();
        let vault = VaultName::parse("personal.kdbx").unwrap();

        let get_ok = ServerMessage::GetOk {
            id: RequestId::new(4),
            sha256: hash,
            mtime: 123,
            body_bytes: BodyBytes::MIN,
        };
        assert_eq!(get_ok.id(), Some(RequestId::new(4)));
        assert_eq!(get_ok.body_bytes(), Some(BodyBytes::MIN));
        assert!(!get_ok.is_event());
        assert_eq!(
            decode_server_message(&encode_server_message(&get_ok).unwrap()).unwrap(),
            get_ok
        );

        let pong = ServerMessage::Pong {
            id: RequestId::new(5),
        };
        assert_eq!(pong.id(), Some(RequestId::new(5)));
        assert_eq!(pong.body_bytes(), None);
        assert!(!pong.is_event());
        assert_eq!(
            decode_server_message(&encode_server_message(&pong).unwrap()).unwrap(),
            pong
        );

        let stat_ok = ServerMessage::StatOk {
            id: RequestId::new(6),
            stat: VaultStat::Missing,
        };
        assert_eq!(stat_ok.id(), Some(RequestId::new(6)));
        assert_eq!(stat_ok.body_bytes(), None);
        assert!(!stat_ok.is_event());
        assert_eq!(
            decode_server_message(&encode_server_message(&stat_ok).unwrap()).unwrap(),
            stat_ok
        );

        let unsub_ok = ServerMessage::UnsubscribeOk {
            id: RequestId::new(7),
        };
        assert_eq!(unsub_ok.id(), Some(RequestId::new(7)));
        assert_eq!(unsub_ok.body_bytes(), None);
        assert!(!unsub_ok.is_event());
        assert_eq!(
            decode_server_message(&encode_server_message(&unsub_ok).unwrap()).unwrap(),
            unsub_ok
        );

        let changed = ServerMessage::Changed {
            vault,
            stat: VaultStat::Missing,
        };
        assert_eq!(changed.id(), None);
        assert_eq!(changed.body_bytes(), None);
        assert!(changed.is_event());
        assert_eq!(
            decode_server_message(&encode_server_message(&changed).unwrap()).unwrap(),
            changed
        );

        assert_eq!(ServerMessage::Heartbeat.id(), None);
        assert_eq!(ServerMessage::Heartbeat.body_bytes(), None);
        assert!(ServerMessage::Heartbeat.is_event());
        assert_eq!(
            decode_server_message(&encode_server_message(&ServerMessage::Heartbeat).unwrap())
                .unwrap(),
            ServerMessage::Heartbeat
        );
    }

    #[test]
    fn error_codes_format_and_map_proto_i32_bijectively() {
        let all_error_codes = [
            (ErrorCode::BadRequest, "bad_request", 1),
            (ErrorCode::UnsupportedVersion, "unsupported_version", 2),
            (ErrorCode::InvalidVaultName, "invalid_vault_name", 3),
            (ErrorCode::NotFound, "not_found", 4),
            (ErrorCode::TooLarge, "too_large", 5),
            (ErrorCode::InvalidKdbx, "invalid_kdbx", 6),
            (ErrorCode::Conflict, "conflict", 7),
            (ErrorCode::InternalError, "internal_error", 8),
        ];
        for (code, expected_str, expected_wire) in all_error_codes {
            assert_eq!(code.as_str(), expected_str);
            assert_eq!(code.to_string(), expected_str);
            assert_eq!(code.to_proto_i32(), expected_wire);
            assert_eq!(ErrorCode::from_proto_i32(expected_wire), Ok(code));
        }

        for invalid in [i32::MIN, -1, 0, 9, 100, i32::MAX] {
            assert_eq!(
                ErrorCode::from_proto_i32(invalid),
                Err(ProtocolError::InvalidErrorCode)
            );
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
            ProtocolError::InvalidProtobuf,
            "invalid_protobuf",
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
            ProtocolError::InvalidResponseId,
            "invalid_response_id",
            ErrorCode::BadRequest,
        ),
        (
            ProtocolError::InvalidErrorCode,
            "invalid_error_code",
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
}

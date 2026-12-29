#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use keepasswm_core_sync_protocol::{
        BodyBytes, ClientRequest, ErrorCode, FRAME_PREFIX_LEN, MAX_ERROR_MESSAGE_BYTES,
        MAX_FEATURE_NAME_BYTES, MAX_FEATURES, MAX_HEADER_BYTES, MAX_SERVER_VERSION_BYTES,
        MAX_VAULT_BYTES, MAX_VAULT_NAME_BYTES, MIN_KDBX_BYTES, PROTOCOL_VERSION, ProtocolError,
        RequestId, ServerMessage, VaultHash, VaultName, VaultStat, decode_client_request,
        decode_client_request_payload, decode_frame_prefix, decode_server_message,
        decode_server_message_payload, encode_client_request, encode_client_request_payload,
        encode_frame_prefix, encode_server_message, encode_server_message_payload,
        validate_kdbx_header,
    };
    use proptest::prelude::*;

    fn arb_request_id() -> impl Strategy<Value = RequestId> {
        prop_oneof![
            Just(0_u64),
            Just(1_u64),
            Just(9_007_199_254_740_991_u64),
            Just(u64::MAX),
            any::<u64>(),
        ]
        .prop_map(RequestId::new)
    }

    fn arb_vault_hash() -> impl Strategy<Value = VaultHash> {
        any::<[u8; 32]>().prop_map(VaultHash::from_bytes)
    }

    fn arb_body_bytes() -> impl Strategy<Value = BodyBytes> {
        prop_oneof![
            Just(MIN_KDBX_BYTES),
            Just(MAX_VAULT_BYTES),
            MIN_KDBX_BYTES..=MAX_VAULT_BYTES,
        ]
        .prop_map(|n| BodyBytes::new(n).unwrap())
    }

    fn arb_valid_vault_name() -> impl Strategy<Value = VaultName> {
        let first_char = prop_oneof![
            proptest::char::range('a', 'z'),
            proptest::char::range('A', 'Z'),
            proptest::char::range('0', '9'),
        ];
        let body_char = prop_oneof![
            proptest::char::range('a', 'z'),
            proptest::char::range('A', 'Z'),
            proptest::char::range('0', '9'),
            Just('_'),
            Just('-'),
            Just('.'),
        ];
        (first_char, prop::collection::vec(body_char, 0..=122)).prop_map(|(first, rest)| {
            let mut s = String::with_capacity(rest.len().saturating_add(6));
            s.push(first);
            let mut prev_dot = false;
            for ch in rest {
                if ch == '.' && prev_dot {
                    s.push('_');
                    prev_dot = false;
                } else {
                    s.push(ch);
                    prev_dot = ch == '.';
                }
            }
            if s.ends_with('.') {
                s.pop();
            }
            if s.len() > MAX_VAULT_NAME_BYTES - 5 {
                s.truncate(MAX_VAULT_NAME_BYTES - 5);
                if s.ends_with('.') {
                    s.pop();
                }
            }
            s.push_str(".kdbx");
            VaultName::parse(&s).unwrap()
        })
    }

    fn arb_vault_stat() -> impl Strategy<Value = VaultStat> {
        prop_oneof![
            Just(VaultStat::Missing),
            (arb_vault_hash(), any::<u64>(), any::<i64>()).prop_map(|(sha256, size, mtime)| {
                VaultStat::Present {
                    sha256,
                    size,
                    mtime,
                }
            }),
        ]
    }

    fn arb_server_version() -> impl Strategy<Value = String> {
        let inner_char =
            prop::sample::select((0x20_u8..=0x7E_u8).map(char::from).collect::<Vec<_>>());
        let edge_char =
            prop::sample::select((0x21_u8..=0x7E_u8).map(char::from).collect::<Vec<_>>());
        prop_oneof![
            edge_char.clone().prop_map(|c| c.to_string()),
            (
                edge_char.clone(),
                prop::collection::vec(inner_char, 0..=(MAX_SERVER_VERSION_BYTES - 2)),
                edge_char,
            )
                .prop_map(|(first, mid, last)| {
                    let mut out = String::with_capacity(mid.len().saturating_add(2));
                    out.push(first);
                    for c in mid {
                        out.push(c);
                    }
                    out.push(last);
                    out
                }),
        ]
    }

    fn arb_feature_name() -> impl Strategy<Value = String> {
        let first_char = prop_oneof![
            proptest::char::range('a', 'z'),
            proptest::char::range('0', '9'),
        ];
        let body_char = prop_oneof![
            proptest::char::range('a', 'z'),
            proptest::char::range('0', '9'),
            Just('.'),
            Just('_'),
            Just('-'),
        ];
        (
            first_char,
            prop::collection::vec(body_char, 0..=(MAX_FEATURE_NAME_BYTES - 1)),
        )
            .prop_map(|(first, rest)| {
                let mut out = String::with_capacity(rest.len().saturating_add(1));
                out.push(first);
                for c in rest {
                    out.push(c);
                }
                out
            })
    }

    fn arb_features() -> impl Strategy<Value = Vec<String>> {
        prop::collection::vec(arb_feature_name(), 0..=MAX_FEATURES).prop_map(|raw| {
            let mut seen = BTreeSet::new();
            raw.into_iter().filter(|f| seen.insert(f.clone())).collect()
        })
    }

    fn arb_error_message() -> impl Strategy<Value = String> {
        let inner_char =
            prop::sample::select((0x20_u8..=0x7E_u8).map(char::from).collect::<Vec<_>>());
        let edge_char =
            prop::sample::select((0x21_u8..=0x7E_u8).map(char::from).collect::<Vec<_>>());
        prop_oneof![
            edge_char.clone().prop_map(|c| c.to_string()),
            (
                edge_char.clone(),
                prop::collection::vec(inner_char, 0..=(MAX_ERROR_MESSAGE_BYTES - 2)),
                edge_char,
            )
                .prop_map(|(first, mid, last)| {
                    let mut out = String::with_capacity(mid.len().saturating_add(2));
                    out.push(first);
                    for c in mid {
                        out.push(c);
                    }
                    out.push(last);
                    out
                }),
        ]
    }

    fn arb_non_conflict_error_code() -> impl Strategy<Value = ErrorCode> {
        prop_oneof![
            Just(ErrorCode::BadRequest),
            Just(ErrorCode::UnsupportedVersion),
            Just(ErrorCode::InvalidVaultName),
            Just(ErrorCode::NotFound),
            Just(ErrorCode::TooLarge),
            Just(ErrorCode::InvalidKdbx),
            Just(ErrorCode::InternalError),
        ]
    }

    fn arb_client_request() -> impl Strategy<Value = ClientRequest> {
        prop_oneof![
            (arb_request_id(), any::<u32>()).prop_map(|(id, v)| ClientRequest::Hello { id, v }),
            arb_request_id().prop_map(|id| ClientRequest::Ping { id }),
            (arb_request_id(), arb_valid_vault_name())
                .prop_map(|(id, vault)| ClientRequest::Stat { id, vault }),
            (arb_request_id(), arb_valid_vault_name())
                .prop_map(|(id, vault)| ClientRequest::Get { id, vault }),
            (
                arb_request_id(),
                arb_valid_vault_name(),
                prop::option::of(arb_vault_hash()),
                arb_body_bytes(),
            )
                .prop_map(|(id, vault, expected_sha256, body_bytes)| {
                    ClientRequest::Put {
                        id,
                        vault,
                        expected_sha256,
                        body_bytes,
                    }
                }),
            (arb_request_id(), arb_valid_vault_name())
                .prop_map(|(id, vault)| ClientRequest::Subscribe { id, vault }),
            (arb_request_id(), arb_valid_vault_name())
                .prop_map(|(id, vault)| ClientRequest::Unsubscribe { id, vault }),
        ]
    }

    fn arb_server_message() -> impl Strategy<Value = ServerMessage> {
        prop_oneof![
            (
                arb_request_id(),
                arb_server_version(),
                arb_body_bytes(),
                arb_features(),
            )
                .prop_map(|(id, server_version, max_vault_bytes, features)| {
                    ServerMessage::HelloOk {
                        id,
                        v: PROTOCOL_VERSION,
                        server_version,
                        max_vault_bytes,
                        features,
                    }
                }),
            arb_request_id().prop_map(|id| ServerMessage::Pong { id }),
            (arb_request_id(), arb_vault_stat())
                .prop_map(|(id, stat)| ServerMessage::StatOk { id, stat }),
            arb_request_id().prop_map(|id| ServerMessage::UnsubscribeOk { id }),
            (
                arb_request_id(),
                arb_vault_hash(),
                any::<i64>(),
                arb_body_bytes()
            )
                .prop_map(|(id, sha256, mtime, body_bytes)| ServerMessage::GetOk {
                    id,
                    sha256,
                    mtime,
                    body_bytes,
                }),
            (
                prop::option::of(arb_request_id()),
                arb_non_conflict_error_code(),
                arb_error_message(),
            )
                .prop_map(|(id, error, message)| ServerMessage::Error {
                    id,
                    error,
                    message,
                    current: None,
                }),
            (
                prop::option::of(arb_request_id()),
                arb_error_message(),
                arb_vault_stat(),
            )
                .prop_map(|(id, message, stat)| ServerMessage::Error {
                    id,
                    error: ErrorCode::Conflict,
                    message,
                    current: Some(stat),
                }),
            (arb_valid_vault_name(), arb_vault_stat())
                .prop_map(|(vault, stat)| ServerMessage::Changed { vault, stat }),
            Just(ServerMessage::Heartbeat),
        ]
    }

    proptest! {
        #[test]
        fn prop_frame_prefix_round_trips_and_rejects_out_of_range(
            len in 1_usize..=MAX_HEADER_BYTES,
            over in (MAX_HEADER_BYTES.saturating_add(1))..=1_000_000_usize,
        ) {
            let prefix = encode_frame_prefix(len).unwrap();
            prop_assert_eq!(decode_frame_prefix(prefix), Ok(len));
            prop_assert_eq!(u32::from_be_bytes(prefix), u32::try_from(len).unwrap());

            prop_assert_eq!(encode_frame_prefix(0), Err(ProtocolError::InvalidFraming));
            prop_assert_eq!(decode_frame_prefix([0, 0, 0, 0]), Err(ProtocolError::InvalidFraming));
            prop_assert_eq!(encode_frame_prefix(over), Err(ProtocolError::HeaderTooLarge));
            prop_assert_eq!(
                decode_frame_prefix(u32::try_from(over).unwrap().to_be_bytes()),
                Err(ProtocolError::HeaderTooLarge)
            );
        }

        #[test]
        fn prop_client_request_round_trips_and_obeys_binary_framing(req in arb_client_request()) {
            let payload = encode_client_request_payload(&req).unwrap();
            prop_assert!(!payload.is_empty());
            prop_assert!(payload.len() <= MAX_HEADER_BYTES);

            let framed = encode_client_request(&req).unwrap();
            prop_assert_eq!(framed.len(), FRAME_PREFIX_LEN.checked_add(payload.len()).unwrap());
            let prefix: [u8; FRAME_PREFIX_LEN] = framed[..FRAME_PREFIX_LEN].try_into().unwrap();
            prop_assert_eq!(decode_frame_prefix(prefix), Ok(payload.len()));
            prop_assert_eq!(&framed[FRAME_PREFIX_LEN..], payload.as_slice());

            let decoded = decode_client_request(&framed).unwrap();
            prop_assert_eq!(&decoded, &req);
            prop_assert_eq!(decode_client_request_payload(&payload), Ok(req.clone()));
            prop_assert_eq!(decoded.id(), req.id());
            prop_assert_eq!(decoded.body_bytes(), req.body_bytes());

            // Truncating 1 byte or appending 1 trailing byte must fail framing validation
            prop_assert_eq!(
                decode_client_request(&framed[..framed.len().checked_sub(1).unwrap()]),
                Err(ProtocolError::InvalidFraming)
            );
            let mut extra = framed.clone();
            extra.push(0x00);
            prop_assert_eq!(decode_client_request(&extra), Err(ProtocolError::InvalidFraming));
        }

        #[test]
        fn prop_server_message_round_trips_and_obeys_binary_framing(msg in arb_server_message()) {
            let payload = encode_server_message_payload(&msg).unwrap();
            prop_assert!(!payload.is_empty());
            prop_assert!(payload.len() <= MAX_HEADER_BYTES);

            let framed = encode_server_message(&msg).unwrap();
            prop_assert_eq!(framed.len(), FRAME_PREFIX_LEN.checked_add(payload.len()).unwrap());
            let prefix: [u8; FRAME_PREFIX_LEN] = framed[..FRAME_PREFIX_LEN].try_into().unwrap();
            prop_assert_eq!(decode_frame_prefix(prefix), Ok(payload.len()));
            prop_assert_eq!(&framed[FRAME_PREFIX_LEN..], payload.as_slice());

            let decoded = decode_server_message(&framed).unwrap();
            prop_assert_eq!(&decoded, &msg);
            prop_assert_eq!(decode_server_message_payload(&payload), Ok(msg.clone()));
            prop_assert_eq!(decoded.id(), msg.id());
            prop_assert_eq!(decoded.body_bytes(), msg.body_bytes());
            prop_assert_eq!(decoded.is_event(), msg.is_event());

            // Truncating 1 byte or appending 1 trailing byte must fail framing validation
            prop_assert_eq!(
                decode_server_message(&framed[..framed.len().checked_sub(1).unwrap()]),
                Err(ProtocolError::InvalidFraming)
            );
            let mut extra = framed.clone();
            extra.push(0x00);
            prop_assert_eq!(decode_server_message(&extra), Err(ProtocolError::InvalidFraming));
        }

        #[test]
        fn prop_vault_name_rejects_traversal_hidden_and_bad_extensions(
            prefix in prop_oneof![
                Just("../"),
                Just(".backups/"),
                Just("."),
                Just("-"),
                Just("_"),
                Just("a/"),
                Just("a\\"),
                Just("a.."),
            ],
            middle in "[a-zA-Z0-9._-]{0,30}",
            suffix in prop_oneof![Just(".kdbx"), Just(".KDBX"), Just(".txt"), Just("")],
        ) {
            let candidate = format!("{prefix}{middle}{suffix}");
            prop_assert_eq!(
                VaultName::parse(&candidate),
                Err(ProtocolError::InvalidVaultName)
            );
        }

        #[test]
        fn prop_vault_hash_round_trips_bytes_and_hex_and_rejects_invalid(
            hash in arb_vault_hash(),
            bad_pos in 0usize..64,
        ) {
            prop_assert_eq!(VaultHash::from_slice(hash.as_bytes()), Ok(hash));
            prop_assert_eq!(
                VaultHash::from_slice(&hash.as_bytes()[..31]),
                Err(ProtocolError::InvalidVaultHash)
            );

            let hex = hash.to_hex_string();
            prop_assert_eq!(hex.len(), 64);
            prop_assert_eq!(VaultHash::parse_hex(&hex), Ok(hash));

            prop_assert_eq!(VaultHash::parse_hex(&hex[..63]), Err(ProtocolError::InvalidVaultHash));
            let extended = format!("{hex}0");
            prop_assert_eq!(VaultHash::parse_hex(&extended), Err(ProtocolError::InvalidVaultHash));

            let mut corrupted = hex.into_bytes();
            corrupted[bad_pos] = b'G';
            let corrupted_str = String::from_utf8(corrupted).unwrap();
            prop_assert_eq!(VaultHash::parse_hex(&corrupted_str), Err(ProtocolError::InvalidVaultHash));
        }

        #[test]
        fn prop_vault_stat_rejects_inconsistent_parts(
            hash in arb_vault_hash(),
            size in 1_u64..=u64::MAX,
            mtime in any::<i64>().prop_filter("non-zero", |&m| m != 0),
        ) {
            prop_assert_eq!(
                VaultStat::from_parts(false, Some(hash), 0, 0),
                Err(ProtocolError::InvalidVaultStat)
            );
            prop_assert_eq!(
                VaultStat::from_parts(false, None, size, 0),
                Err(ProtocolError::InvalidVaultStat)
            );
            prop_assert_eq!(
                VaultStat::from_parts(false, None, 0, mtime),
                Err(ProtocolError::InvalidVaultStat)
            );
            prop_assert_eq!(
                VaultStat::from_parts(true, None, size, mtime),
                Err(ProtocolError::InvalidVaultStat)
            );
        }

        #[test]
        fn prop_arbitrary_bytes_never_panic_and_valid_decodes_round_trip(
            raw in prop::collection::vec(any::<u8>(), 0..=256),
        ) {
            if let Ok(req) = decode_client_request(&raw) {
                let reencoded = encode_client_request(&req).unwrap();
                prop_assert_eq!(decode_client_request(&reencoded), Ok(req));
            }
            if let Ok(req) = decode_client_request_payload(&raw) {
                let reencoded = encode_client_request_payload(&req).unwrap();
                prop_assert_eq!(decode_client_request_payload(&reencoded), Ok(req));
            }
            if let Ok(msg) = decode_server_message(&raw) {
                let reencoded = encode_server_message(&msg).unwrap();
                prop_assert_eq!(decode_server_message(&reencoded), Ok(msg));
            }
            if let Ok(msg) = decode_server_message_payload(&raw) {
                let reencoded = encode_server_message_payload(&msg).unwrap();
                prop_assert_eq!(decode_server_message_payload(&reencoded), Ok(msg));
            }
            let _ = validate_kdbx_header(&raw);
        }
    }
}

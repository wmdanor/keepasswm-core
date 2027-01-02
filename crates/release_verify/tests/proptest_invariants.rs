use std::collections::BTreeMap;

use keepasswm_core_release_verify::{
    CanonValue, Channel, Sha256Hex, TargetPath, VerifyError, canonicalize_json_bytes,
    parse_strict_json, to_olpc_canonical_json, verify_artifact_bytes,
};
use proptest::prelude::*;

fn arb_canon_value() -> impl Strategy<Value = CanonValue> {
    let leaf = prop_oneof![
        Just(CanonValue::Null),
        any::<bool>().prop_map(CanonValue::Bool),
        any::<i64>().prop_map(CanonValue::Int),
        any::<u64>().prop_map(CanonValue::Uint),
        "[\\PC\\n\\t\"\\\\]{0,32}".prop_map(CanonValue::String),
    ];
    leaf.prop_recursive(3, 32, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(CanonValue::Array),
            prop::collection::btree_map("[a-z0-9_]{1,8}", inner, 0..6).prop_map(CanonValue::Object),
        ]
    })
}

proptest! {
    #[test]
    fn olpc_canonical_json_is_deterministic_and_preserves_literal_lf(value in arb_canon_value()) {
        let bytes1 = to_olpc_canonical_json(&value).unwrap();
        let bytes2 = to_olpc_canonical_json(&value).unwrap();
        prop_assert_eq!(&bytes1, &bytes2);

        // Must never emit RFC 8259 `\n` or `\u` escape sequences for strings lacking them.
        if let CanonValue::String(ref s) = value
            && !s.contains('\\')
        {
            let text = std::str::from_utf8(&bytes1).unwrap();
            prop_assert!(!text.contains("\\n"));
            prop_assert!(!text.contains("\\u"));
        }
    }

    #[test]
    fn olpc_canonical_json_object_is_order_independent(
        entries in prop::collection::btree_map("[a-z0-9_]{1,10}", -1000_i64..1000_i64, 0..8)
    ) {
        // Build two JSON strings with opposite key order and verify identical canonical output.
        let forward: String = entries
            .iter()
            .map(|(k, v)| format!("\"{k}\":{v}"))
            .collect::<Vec<_>>()
            .join(",");
        let reverse: String = entries
            .iter()
            .rev()
            .map(|(k, v)| format!("\"{k}\":{v}"))
            .collect::<Vec<_>>()
            .join(",");

        let c_fwd = canonicalize_json_bytes(format!("{{{forward}}}").as_bytes(), 4096).unwrap();
        let c_rev = canonicalize_json_bytes(format!("{{{reverse}}}").as_bytes(), 4096).unwrap();
        prop_assert_eq!(c_fwd, c_rev);
    }

    #[test]
    fn strict_json_always_rejects_duplicate_keys(
        key in "[a-z]{1,8}",
        v1 in 0_u64..100,
        v2 in 0_u64..100,
    ) {
        let raw = format!("{{\"{key}\":{v1},\"{key}\":{v2}}}");
        prop_assert_eq!(
            parse_strict_json(raw.as_bytes(), 4096),
            Err(VerifyError::DuplicateJsonKey)
        );
    }

    #[test]
    fn sha256_round_trips_and_artifact_verification_detects_single_bit_flips(
        data in prop::collection::vec(any::<u8>(), 1..256),
        flip_idx in any::<usize>(),
    ) {
        let digest = Sha256Hex::digest_bytes(&data);
        let hex = digest.to_hex_string();
        prop_assert_eq!(Sha256Hex::parse(&hex), Ok(digest));
        let len = u64::try_from(data.len()).unwrap();
        prop_assert_eq!(verify_artifact_bytes(len, &digest, &data), Ok(()));

        let mut tampered = data;
        let idx = flip_idx.checked_rem(tampered.len()).unwrap();
        tampered[idx] ^= 0x01;
        prop_assert_eq!(
            verify_artifact_bytes(len, &digest, &tampered),
            Err(VerifyError::ArtifactDigestMismatch)
        );
    }

    #[test]
    fn target_path_rejects_traversal_and_control_bytes(
        prefix in "[a-z0-9._+-]{1,8}",
        bad_char in prop_oneof![
            Just('\\'),
            Just(':'),
            Just('\0'),
            Just('\n'),
            Just('\r'),
            Just(' '),
            Just('\x7f'),
        ],
    ) {
        let path = format!("stable/keepasswm-desktop/1.0.0/{prefix}{bad_char}file");
        prop_assert_eq!(
            TargetPath::parse_for_client(&path, Channel::Stable, "keepasswm-desktop"),
            Err(VerifyError::InvalidTargetPath)
        );
        let traversal = format!("stable/keepasswm-desktop/../{prefix}");
        prop_assert_eq!(
            TargetPath::parse_for_client(&traversal, Channel::Stable, "keepasswm-desktop"),
            Err(VerifyError::InvalidTargetPath)
        );
    }

    #[test]
    fn strict_json_preserves_object_with_unique_keys(
        map in prop::collection::btree_map("[a-z]{1,6}", any::<u64>(), 0..8)
    ) {
        let val = CanonValue::Object(
            map.into_iter()
                .map(|(k, v)| (k, CanonValue::Uint(v)))
                .collect::<BTreeMap<_, _>>(),
        );
        let bytes = to_olpc_canonical_json(&val).unwrap();
        let reparsed = parse_strict_json(&bytes, 4096).unwrap();
        prop_assert_eq!(reparsed, val);
    }
}

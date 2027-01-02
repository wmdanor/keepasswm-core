use crate::types::Channel;

/// Pinned production (`stable`) TUF v1.0.37 genesis `1.root.json` trust anchor.
pub const STABLE_GENESIS_ROOT_JSON: &str = include_str!("../../../tuf/stable/1.root.json");

/// Exact lowercase hex SHA-256 digest of [`STABLE_GENESIS_ROOT_JSON`].
pub const STABLE_GENESIS_ROOT_SHA256: &str =
    "95a2dc25e69f0c3627c9714ff7a654042e66ec5fa25c68b3f8791e32a1ca8696";

/// Pinned opt-in (`preview`) TUF v1.0.37 genesis `1.root.json` trust anchor.
pub const PREVIEW_GENESIS_ROOT_JSON: &str = include_str!("../../../tuf/preview/1.root.json");

/// Exact lowercase hex SHA-256 digest of [`PREVIEW_GENESIS_ROOT_JSON`].
pub const PREVIEW_GENESIS_ROOT_SHA256: &str =
    "cd0397d7c59b32cab1ba32600bf0a02b5bad2f5f0656bbf29010f6a57395c1e3";

/// Compiled-in TUF genesis trust anchor for a single isolated `KeePassWM` release channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinnedTrustAnchor {
    /// Channel (`stable` or `preview`) bound to this trust anchor.
    pub channel: Channel,
    /// Exact lowercase hex SHA-256 digest of `root_json`.
    pub genesis_sha256: &'static str,
    /// Raw UTF-8 TUF genesis `1.root.json` metadata document.
    pub root_json: &'static str,
}

/// Return the compiled-in TUF genesis trust anchor for `channel`.
#[must_use]
pub const fn pinned_trust_anchor(channel: Channel) -> PinnedTrustAnchor {
    match channel {
        Channel::Stable => PinnedTrustAnchor {
            channel: Channel::Stable,
            genesis_sha256: STABLE_GENESIS_ROOT_SHA256,
            root_json: STABLE_GENESIS_ROOT_JSON,
        },
        Channel::Preview => PinnedTrustAnchor {
            channel: Channel::Preview,
            genesis_sha256: PREVIEW_GENESIS_ROOT_SHA256,
            root_json: PREVIEW_GENESIS_ROOT_JSON,
        },
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "Deterministic unit tests for embedded TUF genesis trust anchors"
)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::{
        Sha256Hex, VerifyError, VerifyRootChainInput, parse_tuf_utc_timestamp, verify_root_chain,
    };

    const TEST_NOW_2027: &str = "2027-01-03T00:00:00Z";

    #[test]
    fn pinned_anchors_match_exact_digests_and_verify_root_chain() {
        let now_utc = parse_tuf_utc_timestamp(TEST_NOW_2027).unwrap();

        for (channel, expected_sha, expected_json, expected_expires) in [
            (
                Channel::Stable,
                STABLE_GENESIS_ROOT_SHA256,
                STABLE_GENESIS_ROOT_JSON,
                "2047-01-02T15:09:05Z",
            ),
            (
                Channel::Preview,
                PREVIEW_GENESIS_ROOT_SHA256,
                PREVIEW_GENESIS_ROOT_JSON,
                "2047-01-02T15:09:06Z",
            ),
        ] {
            let anchor = pinned_trust_anchor(channel);
            assert_eq!(anchor.channel, channel);
            assert_eq!(anchor.genesis_sha256, expected_sha);
            assert_eq!(anchor.root_json, expected_json);

            let computed = Sha256Hex::digest_bytes(anchor.root_json.as_bytes());
            assert_eq!(computed.to_hex_string(), anchor.genesis_sha256);

            let verified = verify_root_chain(&VerifyRootChainInput {
                now_utc,
                expected_genesis_sha256: Sha256Hex::parse(anchor.genesis_sha256).unwrap(),
                genesis_root_json: anchor.root_json.to_owned(),
                root_updates: Vec::new(),
            })
            .expect("embedded genesis root must pass verify_root_chain");

            assert_eq!(verified.final_version.get(), 1);
            assert_eq!(
                verified.genesis_sha256.to_hex_string(),
                anchor.genesis_sha256
            );
            assert_eq!(
                verified.final_expires_utc,
                parse_tuf_utc_timestamp(expected_expires).unwrap()
            );
        }
    }

    #[test]
    fn pinned_anchors_have_sixteen_mutually_disjoint_keyids() {
        let mut all_keyids = BTreeSet::new();

        for root_json in [STABLE_GENESIS_ROOT_JSON, PREVIEW_GENESIS_ROOT_JSON] {
            let doc: serde_json::Value = serde_json::from_str(root_json).unwrap();
            let signed = doc
                .get("signed")
                .and_then(serde_json::Value::as_object)
                .unwrap();
            let keys = signed
                .get("keys")
                .and_then(serde_json::Value::as_object)
                .unwrap();
            assert_eq!(keys.len(), 8);

            let mut channel_role_keyids = BTreeSet::new();
            let roles = signed
                .get("roles")
                .and_then(serde_json::Value::as_object)
                .unwrap();
            for role in ["root", "targets", "snapshot", "timestamp"] {
                let role_obj = roles
                    .get(role)
                    .and_then(serde_json::Value::as_object)
                    .unwrap();
                assert_eq!(
                    role_obj
                        .get("threshold")
                        .and_then(serde_json::Value::as_u64),
                    Some(2)
                );
                let kids = role_obj
                    .get("keyids")
                    .and_then(serde_json::Value::as_array)
                    .unwrap();
                assert_eq!(kids.len(), 2);
                for kid in kids {
                    let kid_str = kid.as_str().unwrap().to_owned();
                    assert!(keys.contains_key(&kid_str));
                    assert!(
                        channel_role_keyids.insert(kid_str.clone()),
                        "duplicate keyid across roles in same channel: {kid_str}"
                    );
                    assert!(
                        all_keyids.insert(kid_str.clone()),
                        "overlapping keyid across channels: {kid_str}"
                    );
                }
            }
            assert_eq!(channel_role_keyids.len(), 8);
        }

        assert_eq!(all_keyids.len(), 16);
    }

    #[test]
    fn cross_channel_genesis_verification_fails_closed() {
        let now_utc = parse_tuf_utc_timestamp(TEST_NOW_2027).unwrap();

        for (wrong_sha, root_json) in [
            (PREVIEW_GENESIS_ROOT_SHA256, STABLE_GENESIS_ROOT_JSON),
            (STABLE_GENESIS_ROOT_SHA256, PREVIEW_GENESIS_ROOT_JSON),
        ] {
            let err = verify_root_chain(&VerifyRootChainInput {
                now_utc,
                expected_genesis_sha256: Sha256Hex::parse(wrong_sha).unwrap(),
                genesis_root_json: root_json.to_owned(),
                root_updates: Vec::new(),
            })
            .unwrap_err();
            assert_eq!(err, VerifyError::InvalidInput);
        }
    }
}

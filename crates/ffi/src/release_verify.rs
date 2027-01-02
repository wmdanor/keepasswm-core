//! Stateless JSON-over-C-ABI bindings for TUF v1.0.37 dual-family PQ release verification
//! (`keepasswm-core-release-verify`, specified in `rules/release-signing.md`).
//!
//! All 64-bit integer fields (`now_utc`, `length`, `monotonic_build`, `android_version_code`,
//! `root_version`, etc.) are encoded as canonical base-10 ASCII strings so every host runtime
//! (Qt `QJsonValue`, C#, JS) preserves full 64-bit precision without IEEE-754 rounding.
//! Raw TUF metadata documents are passed as exact UTF-8 strings so byte-exact SHA-256, length,
//! BOM, duplicate-key, float, and OLPC Canonical JSON checks operate on unmodified metadata.

use std::fmt;

use keepasswm_core_release_verify::{
    Channel, ChannelState, MonotonicBuild, Sha256Hex, TargetExpectation, UnixSeconds,
    VerifiedTarget, VerifyMetadataInput, VerifyRootChainInput, VerifyStatus, pinned_trust_anchor,
    verify_artifact_digest, verify_metadata, verify_root_chain,
};
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::protocol::{JsonObject, Status, deserialize_json_object, serialize_response};

/// Rules version for all v1 `release_verify.*` FFI operations.
pub const RELEASE_VERIFY_RULES_VERSION: u32 = 1;

/// Operation identifier for full 6-step TUF v1.0.37 dual-family PQ metadata verification.
pub const RELEASE_VERIFY_METADATA_OP: &str = "release_verify.verify_metadata";

/// Operation identifier for verifying a sequential `1.root.json -> ... -> N.root.json` chain.
pub const RELEASE_VERIFY_ROOT_CHAIN_OP: &str = "release_verify.verify_root_chain";

/// Operation identifier for constant-time verification of a streamed artifact's length and SHA-256.
pub const RELEASE_VERIFY_ARTIFACT_OP: &str = "release_verify.verify_artifact";

/// Operation identifier for retrieving the compiled-in TUF genesis trust anchor for a channel.
pub const RELEASE_VERIFY_PINNED_ANCHOR_OP: &str = "release_verify.pinned_anchor";

/// Unsigned 64-bit integer deserialized strictly from a canonical base-10 ASCII string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DecimalU64(u64);

impl<'de> Deserialize<'de> for DecimalU64 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct DecimalU64Visitor;

        impl Visitor<'_> for DecimalU64Visitor {
            type Value = DecimalU64;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a canonical base-10 unsigned 64-bit decimal string")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                let is_canonical = value == "0"
                    || (!value.is_empty()
                        && !value.starts_with('0')
                        && value.bytes().all(|b| b.is_ascii_digit()));
                if !is_canonical {
                    return Err(E::custom("invalid canonical base-10 u64 string"));
                }
                let parsed = value
                    .parse::<u64>()
                    .map_err(|_| E::custom("u64 decimal overflow"))?;
                Ok(DecimalU64(parsed))
            }
        }

        deserializer.deserialize_str(DecimalU64Visitor)
    }
}

/// Signed 64-bit integer deserialized strictly from a canonical base-10 ASCII string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DecimalI64(i64);

impl<'de> Deserialize<'de> for DecimalI64 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct DecimalI64Visitor;

        impl Visitor<'_> for DecimalI64Visitor {
            type Value = DecimalI64;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a canonical base-10 signed 64-bit decimal string")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                let digits = value.strip_prefix('-').unwrap_or(value);
                let is_negative = value.starts_with('-');
                let is_canonical = if is_negative {
                    !digits.is_empty()
                        && !digits.starts_with('0')
                        && digits.bytes().all(|b| b.is_ascii_digit())
                } else {
                    digits == "0"
                        || (!digits.is_empty()
                            && !digits.starts_with('0')
                            && digits.bytes().all(|b| b.is_ascii_digit()))
                };
                if !is_canonical {
                    return Err(E::custom("invalid canonical base-10 i64 string"));
                }
                let parsed = value
                    .parse::<i64>()
                    .map_err(|_| E::custom("i64 decimal overflow"))?;
                Ok(DecimalI64(parsed))
            }
        }

        deserializer.deserialize_str(DecimalI64Visitor)
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ChannelStateDto {
    genesis_sha256: String,
    root_json: String,
    timestamp_json: Option<String>,
    snapshot_json: Option<String>,
    targets_json: Option<String>,
}

impl ChannelStateDto {
    fn from_domain(state: ChannelState) -> Self {
        Self {
            genesis_sha256: state.genesis_sha256.to_hex_string(),
            root_json: state.root_json,
            timestamp_json: state.timestamp_json,
            snapshot_json: state.snapshot_json,
            targets_json: state.targets_json,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TargetExpectationInput {
    target_path: String,
    repo: String,
    platform: String,
    artifact_kind: String,
    installed_version: String,
    installed_monotonic_build: DecimalU64,
    allow_same_version: bool,
    android_package_id: Option<String>,
    installed_android_version_code: Option<DecimalU64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyMetadataRequest {
    now_utc: DecimalI64,
    channel: String,
    embedded_genesis_sha256: String,
    embedded_root_json: String,
    cached_state: Option<JsonObject<ChannelStateDto>>,
    fetched_root_updates: Vec<String>,
    fetched_timestamp_json: String,
    fetched_snapshot_json: Option<String>,
    fetched_targets_json: Option<String>,
    expected_target: JsonObject<TargetExpectationInput>,
}

#[derive(Debug, Serialize)]
struct VerifiedTargetDto {
    target_path: String,
    length: String,
    sha256: String,
    channel: &'static str,
    repo: String,
    platform: String,
    artifact_kind: String,
    version: String,
    monotonic_build: String,
    min_updater_version: Option<String>,
    android_package_id: Option<String>,
    android_version_code: Option<String>,
}

impl VerifiedTargetDto {
    fn from_domain(target: VerifiedTarget) -> Self {
        Self {
            target_path: target.target_path,
            length: target.length.to_string(),
            sha256: target.sha256.to_hex_string(),
            channel: target.channel.as_str(),
            repo: target.repo,
            platform: target.platform,
            artifact_kind: target.artifact_kind,
            version: target.version,
            monotonic_build: target.monotonic_build.get().to_string(),
            min_updater_version: target.min_updater_version,
            android_package_id: target.android_package_id,
            android_version_code: target.android_version_code.map(|c| c.to_string()),
        }
    }
}

#[derive(Debug, Serialize)]
struct UpToDateDto {
    version: String,
    monotonic_build: String,
}

#[derive(Debug, Serialize)]
struct ManualUpdateDto {
    min_updater_version: String,
    target_version: String,
}

#[derive(Debug, Serialize)]
struct VerifyMetadataOkDto {
    ok: bool,
    status: &'static str,
    target: Option<VerifiedTargetDto>,
    up_to_date: Option<UpToDateDto>,
    manual_update: Option<ManualUpdateDto>,
    next_state: ChannelStateDto,
    root_version: String,
    timestamp_version: String,
    snapshot_version: String,
    targets_version: String,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum VerifyMetadataResponse {
    Ok(Box<VerifyMetadataOkDto>),
    Err {
        ok: bool,
        error: &'static str,
        next_state: Option<ChannelStateDto>,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyRootChainRequest {
    now_utc: DecimalI64,
    expected_genesis_sha256: String,
    genesis_root_json: String,
    root_updates: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum VerifyRootChainResponse {
    Ok {
        ok: bool,
        genesis_sha256: String,
        final_version: String,
        final_expires_utc: String,
    },
    Err {
        ok: bool,
        error: &'static str,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyArtifactRequest {
    expected_length: DecimalU64,
    expected_sha256: String,
    actual_length: DecimalU64,
    actual_sha256: String,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum VerifyArtifactResponse {
    Ok { ok: bool },
    Err { ok: bool, error: &'static str },
}

/// Handle `release_verify.verify_metadata` (`rules: 1`).
///
/// Whenever `next_state` is non-null in the JSON output (including on `up_to_date`,
/// `manual_update_required`, or `ok: false` errors), callers MUST atomically persist `next_state`
/// to local disk before surfacing the outcome so verified root revocations and anti-rollback
/// metadata version floors are never lost.
pub fn handle_verify_metadata(raw_input: &str) -> Result<Vec<u8>, Status> {
    let req: VerifyMetadataRequest = deserialize_json_object(raw_input)?;
    let response = match convert_metadata_request(req) {
        Err(err) => VerifyMetadataResponse::Err {
            ok: false,
            error: err.as_str(),
            next_state: None,
        },
        Ok(input) => match verify_metadata(&input) {
            Ok(out) => {
                let (status, target, up_to_date, manual_update) = match out.status {
                    VerifyStatus::Verified(t) => (
                        "verified",
                        Some(VerifiedTargetDto::from_domain(t)),
                        None,
                        None,
                    ),
                    VerifyStatus::UpToDate {
                        version,
                        monotonic_build,
                    } => (
                        "up_to_date",
                        None,
                        Some(UpToDateDto {
                            version,
                            monotonic_build: monotonic_build.get().to_string(),
                        }),
                        None,
                    ),
                    VerifyStatus::ManualUpdateRequired {
                        min_updater_version,
                        target_version,
                    } => (
                        "manual_update_required",
                        None,
                        None,
                        Some(ManualUpdateDto {
                            min_updater_version,
                            target_version,
                        }),
                    ),
                };
                VerifyMetadataResponse::Ok(Box::new(VerifyMetadataOkDto {
                    ok: true,
                    status,
                    target,
                    up_to_date,
                    manual_update,
                    next_state: ChannelStateDto::from_domain(out.next_state),
                    root_version: out.root_version.get().to_string(),
                    timestamp_version: out.timestamp_version.get().to_string(),
                    snapshot_version: out.snapshot_version.get().to_string(),
                    targets_version: out.targets_version.get().to_string(),
                }))
            }
            Err(err) => VerifyMetadataResponse::Err {
                ok: false,
                error: err.error.as_str(),
                next_state: err.next_state.map(|s| ChannelStateDto::from_domain(*s)),
            },
        },
    };
    serialize_response(
        RELEASE_VERIFY_METADATA_OP,
        RELEASE_VERIFY_RULES_VERSION,
        response,
    )
}

fn convert_metadata_request(
    req: VerifyMetadataRequest,
) -> Result<VerifyMetadataInput, keepasswm_core_release_verify::VerifyError> {
    let channel = Channel::parse(&req.channel)?;
    let embedded_genesis_sha256 = Sha256Hex::parse(&req.embedded_genesis_sha256)?;
    let cached_state = match req.cached_state {
        Some(JsonObject(cs)) => Some(ChannelState {
            genesis_sha256: Sha256Hex::parse(&cs.genesis_sha256)?,
            root_json: cs.root_json,
            timestamp_json: cs.timestamp_json,
            snapshot_json: cs.snapshot_json,
            targets_json: cs.targets_json,
        }),
        None => None,
    };
    let expected_target = req.expected_target.0;
    let installed_monotonic_build =
        MonotonicBuild::new(expected_target.installed_monotonic_build.0)?;

    Ok(VerifyMetadataInput {
        now_utc: UnixSeconds::new(req.now_utc.0),
        channel,
        embedded_genesis_sha256,
        embedded_root_json: req.embedded_root_json,
        cached_state,
        fetched_root_updates: req.fetched_root_updates,
        fetched_timestamp_json: req.fetched_timestamp_json,
        fetched_snapshot_json: req.fetched_snapshot_json,
        fetched_targets_json: req.fetched_targets_json,
        expected_target: TargetExpectation {
            target_path: expected_target.target_path,
            repo: expected_target.repo,
            platform: expected_target.platform,
            artifact_kind: expected_target.artifact_kind,
            installed_version: expected_target.installed_version,
            installed_monotonic_build,
            allow_same_version: expected_target.allow_same_version,
            android_package_id: expected_target.android_package_id,
            installed_android_version_code: expected_target
                .installed_android_version_code
                .map(|c| c.0),
        },
    })
}

/// Handle `release_verify.verify_root_chain` (`rules: 1`).
pub fn handle_verify_root_chain(raw_input: &str) -> Result<Vec<u8>, Status> {
    let req: VerifyRootChainRequest = deserialize_json_object(raw_input)?;
    let domain_result = Sha256Hex::parse(&req.expected_genesis_sha256).and_then(|genesis| {
        verify_root_chain(&VerifyRootChainInput {
            now_utc: UnixSeconds::new(req.now_utc.0),
            expected_genesis_sha256: genesis,
            genesis_root_json: req.genesis_root_json,
            root_updates: req.root_updates,
        })
    });
    let response = match domain_result {
        Ok(out) => VerifyRootChainResponse::Ok {
            ok: true,
            genesis_sha256: out.genesis_sha256.to_hex_string(),
            final_version: out.final_version.get().to_string(),
            final_expires_utc: out.final_expires_utc.get().to_string(),
        },
        Err(err) => VerifyRootChainResponse::Err {
            ok: false,
            error: err.as_str(),
        },
    };
    serialize_response(
        RELEASE_VERIFY_ROOT_CHAIN_OP,
        RELEASE_VERIFY_RULES_VERSION,
        response,
    )
}

/// Handle `release_verify.verify_artifact` (`rules: 1`).
pub fn handle_verify_artifact(raw_input: &str) -> Result<Vec<u8>, Status> {
    let req: VerifyArtifactRequest = deserialize_json_object(raw_input)?;
    let domain_result = Sha256Hex::parse(&req.expected_sha256).and_then(|exp_sha| {
        let act_sha = Sha256Hex::parse(&req.actual_sha256)?;
        verify_artifact_digest(
            req.expected_length.0,
            &exp_sha,
            req.actual_length.0,
            &act_sha,
        )
    });
    let response = match domain_result {
        Ok(()) => VerifyArtifactResponse::Ok { ok: true },
        Err(err) => VerifyArtifactResponse::Err {
            ok: false,
            error: err.as_str(),
        },
    };
    serialize_response(
        RELEASE_VERIFY_ARTIFACT_OP,
        RELEASE_VERIFY_RULES_VERSION,
        response,
    )
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PinnedAnchorRequest {
    channel: String,
}

#[derive(Debug, Serialize)]
struct PinnedAnchorOutput {
    channel: &'static str,
    genesis_sha256: &'static str,
    root_json: &'static str,
}

/// Handle `release_verify.pinned_anchor` (`rules: 1`).
pub fn handle_pinned_anchor(raw_input: &str) -> Result<Vec<u8>, Status> {
    let req: PinnedAnchorRequest = deserialize_json_object(raw_input)?;
    let channel = Channel::parse(&req.channel).map_err(|_| Status::BadInput)?;
    let anchor = pinned_trust_anchor(channel);
    serialize_response(
        RELEASE_VERIFY_PINNED_ANCHOR_OP,
        RELEASE_VERIFY_RULES_VERSION,
        PinnedAnchorOutput {
            channel: anchor.channel.as_str(),
            genesis_sha256: anchor.genesis_sha256,
            root_json: anchor.root_json,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal_parsers_reject_non_canonical_and_non_string_values() {
        for valid in ["\"0\"", "\"1\"", "\"18446744073709551615\""] {
            assert!(serde_json::from_str::<DecimalU64>(valid).is_ok());
        }
        for invalid in [
            "0",
            "\"\"",
            "\"00\"",
            "\"01\"",
            "\"-1\"",
            "\"+1\"",
            "\"1a\"",
            "\"18446744073709551616\"",
        ] {
            let err = serde_json::from_str::<DecimalU64>(invalid).unwrap_err();
            assert_ne!(err.to_string(), "");
        }
        assert!(
            serde_json::from_str::<DecimalU64>("42")
                .unwrap_err()
                .to_string()
                .contains("canonical base-10 unsigned 64-bit decimal string")
        );

        for valid in [
            "\"0\"",
            "\"1\"",
            "\"-1\"",
            "\"9223372036854775807\"",
            "\"-9223372036854775808\"",
        ] {
            assert!(serde_json::from_str::<DecimalI64>(valid).is_ok());
        }
        for invalid in [
            "0",
            "\"\"",
            "\"-\"",
            "\"-0\"",
            "\"00\"",
            "\"01\"",
            "\"-01\"",
            "\"+1\"",
            "\"1a\"",
            "\"9223372036854775808\"",
            "\"-9223372036854775809\"",
        ] {
            let err = serde_json::from_str::<DecimalI64>(invalid).unwrap_err();
            assert_ne!(err.to_string(), "");
        }
        assert!(
            serde_json::from_str::<DecimalI64>("42")
                .unwrap_err()
                .to_string()
                .contains("canonical base-10 signed 64-bit decimal string")
        );
    }
}

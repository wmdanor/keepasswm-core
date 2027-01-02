#![forbid(unsafe_code)]

//! Pure, deterministic, I/O-free **TUF v1.0.37 + Dual-Family Post-Quantum** release verifier
//! implementing [`rules/release-signing.md`](../../rules/release-signing.md) (`SIGNING_SPEC_VERSION = 1`).
//!
//! Enforces:
//! - OLPC Canonical JSON serialization via `serde_json::Serializer::with_formatter` (preserving
//!   literal `0x0A` LF bytes inside PEM strings verbatim) and strict JSON parsing (no BOM, no
//!   duplicate keys at any depth, no floating-point numbers, bounded metadata sizes).
//! - Mandatory dual-family PQ multi-signature verification on every TUF role:
//!   - **Family A (`Lattice`):** TAP 21 v1 pure FIPS 204 `ML-DSA-87` (`ml-dsa-87/1`, RFC 9881 SPKI)
//!   - **Family B (`HashBased`):** `KeePassWM` TAP 9 pure FIPS 205 `SLH-DSA-SHAKE-256s`
//!     (`kpwm-slh-dsa-shake-256s/1`, RFC 9909 SPKI)
//! - Exact 68-byte TAP 21 v1 pre-signing framing (`"tuf" || 0x01 || SHA-512(canonical_json(signed))`),
//!   duplicate `keyid` hard-rejection, and `keyid == sha256(olpc_canonical_json(key_obj))`.
//! - Full TUF v1.0.37 verification order (genesis binding, sequential root rotation with atomic
//!   cache invalidation, equal-timestamp expiry enforcement, fast-forward-safe snapshot/targets
//!   verification, strict POSIX target path + channel + SemVer/monotonic-build + Android checks).
//!
//! This crate performs zero filesystem I/O, zero network I/O, zero system clock reads, zero RNG,
//! zero logging, and zero global mutable state.

mod anchors;
mod canonical_json;
mod crypto;
mod error;
mod metadata;
mod verifier;

pub use crate::anchors::{
    PREVIEW_GENESIS_ROOT_JSON, PREVIEW_GENESIS_ROOT_SHA256, PinnedTrustAnchor,
    STABLE_GENESIS_ROOT_JSON, STABLE_GENESIS_ROOT_SHA256, pinned_trust_anchor,
};
pub use crate::canonical_json::{
    CanonValue, canonicalize_json_bytes, parse_strict_json, to_olpc_canonical_json,
};
pub use crate::crypto::{
    ML_DSA_87_PUBLIC_KEY_LEN, ML_DSA_87_SIGNATURE_LEN, OID_ML_DSA_87, OID_SLH_DSA_SHAKE_256S,
    SLH_DSA_SHAKE_256S_PUBLIC_KEY_LEN, SLH_DSA_SHAKE_256S_SIGNATURE_LEN, TAP21_PREFIX_V1,
    build_tap21_v1_presign_message, compute_keyid,
};
pub use crate::error::VerifyError;
pub use crate::metadata::parse_tuf_utc_timestamp;
pub use crate::types::{
    Channel, ChannelState, KeyId, KeyScheme, MAX_ROOT_BYTES, MAX_ROOT_ROTATIONS,
    MAX_SNAPSHOT_BYTES, MAX_TARGET_PATH_BYTES, MAX_TARGETS_BYTES, MAX_TIMESTAMP_BYTES,
    MonotonicBuild, PqFamily, SIGNING_SPEC_VERSION, Sha256Hex, TargetExpectation, TargetPath,
    TufVersion, UnixSeconds, VerifiedRootChain, VerifiedTarget, VerifyMetadataError,
    VerifyMetadataInput, VerifyMetadataOutput, VerifyRootChainInput, VerifyStatus,
};
pub use crate::verifier::{
    verify_artifact_bytes, verify_artifact_digest, verify_metadata, verify_root_chain,
    verify_root_transition, verify_targets_against_root_ignoring_expiry, verify_targets_standalone,
};

mod types;

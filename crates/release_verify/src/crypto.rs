use std::collections::{BTreeMap, BTreeSet};

use ml_dsa::MlDsa87;
use pkcs8::der::Decode as _;
use pkcs8::{ObjectIdentifier, SubjectPublicKeyInfoRef};
use sha2::{Digest, Sha512};
use slh_dsa::Shake256s;

use crate::error::VerifyError;
use crate::metadata::{RoleSpec, SignatureEntry};
use crate::types::{KeyId, KeyScheme, PqFamily};

/// TAP 21 v1 domain-separation prefix: ASCII `"tuf"` (`0x74, 0x75, 0x66`) + protocol version `0x01`.
pub const TAP21_PREFIX_V1: [u8; 4] = [0x74, 0x75, 0x66, 0x01];

/// RFC 9881 OID for `id-ml-dsa-87` (`2.16.840.1.101.3.4.3.19`).
pub const OID_ML_DSA_87: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");

/// RFC 9909 OID for `id-slh-dsa-shake-256s` (`2.16.840.1.101.3.4.3.30`).
pub const OID_SLH_DSA_SHAKE_256S: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.30");

/// Raw FIPS 204 `ML-DSA-87` public key length in bytes.
pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2_592;

/// Raw FIPS 204 `ML-DSA-87` signature length in bytes.
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4_627;

/// Raw FIPS 205 `SLH-DSA-SHAKE-256s` public key length in bytes.
pub const SLH_DSA_SHAKE_256S_PUBLIC_KEY_LEN: usize = 64;

/// Raw FIPS 205 `SLH-DSA-SHAKE-256s` signature length in bytes.
pub const SLH_DSA_SHAKE_256S_SIGNATURE_LEN: usize = 29_792;

/// Parsed and validated TUF public key for Policy v1 verification.
#[derive(Debug, Clone)]
pub enum VerifiedKey {
    /// Pure FIPS 204 `ML-DSA-87` verifying key (boxed to keep enum stack size compact).
    MlDsa87(Box<ml_dsa::VerifyingKey<MlDsa87>>),
    /// Pure FIPS 205 `SLH-DSA-SHAKE-256s` verifying key.
    SlhDsaShake256s(slh_dsa::VerifyingKey<Shake256s>),
    /// Unrecognized future scheme preserved for fail-closed agility; never counts toward
    /// threshold or PQ family coverage.
    UnknownFuture,
}

/// Construct the exact 68-byte TAP 21 v1 pre-signing byte string:
/// `0x74 || 0x75 || 0x66 || 0x01 || SHA-512(canonical_signed_json)`.
#[must_use]
pub fn build_tap21_v1_presign_message(canonical_signed_json: &[u8]) -> [u8; 68] {
    let digest = Sha512::digest(canonical_signed_json);
    let mut message = [0_u8; 68];
    let (prefix, hash_slot) = message.split_at_mut(4);
    prefix.copy_from_slice(&TAP21_PREFIX_V1);
    hash_slot.copy_from_slice(&digest);
    message
}

/// Dispatch `(keytype, scheme)` strictly through the Policy v1 allowlist (`rules/release-signing.md` §3.1).
///
/// - Returns `Ok(Some(scheme))` for Policy v1 required schemes (`ml-dsa-87/1`, `kpwm-slh-dsa-shake-256s/1`).
/// - Returns `Err(VerifyError::UnsupportedKeyScheme)` for disallowed legacy schemes, malformed or
///   unsupported versions of known schemes (e.g., `/2`, `/01`), or mismatched `keytype`/`scheme`.
/// - Returns `Ok(None)` for genuinely unknown future `(keytype, scheme)` pairs (fail-closed agility:
///   ignored when counting signatures/family coverage).
///
/// # Errors
/// Returns [`VerifyError::UnsupportedKeyScheme`] on disallowed or mismatched schemes.
pub fn dispatch_key_scheme(keytype: &str, scheme: &str) -> Result<Option<KeyScheme>, VerifyError> {
    if keytype.is_empty() || scheme.is_empty() {
        return Err(VerifyError::UnsupportedKeyScheme);
    }

    if is_disallowed_legacy(keytype, scheme) {
        return Err(VerifyError::UnsupportedKeyScheme);
    }

    match keytype {
        "ml-dsa" => {
            if scheme == "ml-dsa-87/1" {
                Ok(Some(KeyScheme::MlDsa87V1))
            } else {
                Err(VerifyError::UnsupportedKeyScheme)
            }
        }
        "kpwm-slh-dsa" => {
            if scheme == "kpwm-slh-dsa-shake-256s/1" {
                Ok(Some(KeyScheme::KpwmSlhDsaShake256sV1))
            } else {
                Err(VerifyError::UnsupportedKeyScheme)
            }
        }
        _ => {
            if scheme.starts_with("ml-dsa") || scheme.starts_with("kpwm-slh-dsa") {
                return Err(VerifyError::UnsupportedKeyScheme);
            }
            Ok(None)
        }
    }
}

fn is_disallowed_legacy(keytype: &str, scheme: &str) -> bool {
    let kt = keytype.to_ascii_lowercase();
    let sc = scheme.to_ascii_lowercase();

    matches!(
        kt.as_str(),
        "ed25519" | "rsa" | "ecdsa" | "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "dsa"
    ) || sc.starts_with("ed25519")
        || sc.starts_with("rsa")
        || sc.starts_with("ecdsa")
        || sc.starts_with("dsa")
}

/// Parse and validate a public key from `(keytype, scheme, keyval.public)` using strict
/// RFC 7468 PEM and DER `SubjectPublicKeyInfo` decoding (RFC 9881 / RFC 9909).
///
/// # Errors
/// - [`VerifyError::UnsupportedKeyScheme`] on disallowed/mismatched `keytype` or `scheme`.
/// - [`VerifyError::InvalidPublicKey`] on invalid PEM, wrong PEM label, non-DER SPKI, wrong OID,
///   present `AlgorithmIdentifier` parameters, unused bits, or wrong raw key length.
pub fn parse_verified_key(
    keytype: &str,
    scheme: &str,
    public_pem: &str,
) -> Result<VerifiedKey, VerifyError> {
    let Some(parsed_scheme) = dispatch_key_scheme(keytype, scheme)? else {
        if public_pem.is_empty() {
            return Err(VerifyError::InvalidPublicKey);
        }
        return Ok(VerifiedKey::UnknownFuture);
    };

    let (label, der_bytes) = pkcs8::der::pem::decode_vec(public_pem.as_bytes())
        .map_err(|_| VerifyError::InvalidPublicKey)?;
    if label != "PUBLIC KEY" {
        return Err(VerifyError::InvalidPublicKey);
    }

    let spki =
        SubjectPublicKeyInfoRef::from_der(&der_bytes).map_err(|_| VerifyError::InvalidPublicKey)?;

    // Both RFC 9881 (ML-DSA) and RFC 9909 (SLH-DSA) mandate absent AlgorithmIdentifier parameters.
    // Enforce this explicitly for both algorithms (slh-dsa's TryFrom does not check parameters).
    if spki.algorithm.parameters.is_some() {
        return Err(VerifyError::InvalidPublicKey);
    }

    match parsed_scheme {
        KeyScheme::MlDsa87V1 => {
            // `VerifyingKey::<MlDsa87>::try_from(spki)` enforces OID `id-ml-dsa-87`,
            // absent parameters, zero unused bitstring bits, and exact 2,592-byte key length.
            let vk = ml_dsa::VerifyingKey::<MlDsa87>::try_from(spki)
                .map_err(|_| VerifyError::InvalidPublicKey)?;
            Ok(VerifiedKey::MlDsa87(Box::new(vk)))
        }
        KeyScheme::KpwmSlhDsaShake256sV1 => {
            if spki.algorithm.oid != OID_SLH_DSA_SHAKE_256S {
                return Err(VerifyError::InvalidPublicKey);
            }
            let raw_key_bytes = spki
                .subject_public_key
                .as_bytes()
                .ok_or(VerifyError::InvalidPublicKey)?;
            // `VerifyingKey::<Shake256s>::try_from` enforces exact 64-byte key length.
            let vk = slh_dsa::VerifyingKey::<Shake256s>::try_from(raw_key_bytes)
                .map_err(|_| VerifyError::InvalidPublicKey)?;
            Ok(VerifiedKey::SlhDsaShake256s(vk))
        }
    }
}

fn verify_single_signature(
    pre_msg: &[u8; 68],
    key: &VerifiedKey,
    sig_hex: &str,
) -> Result<Option<PqFamily>, VerifyError> {
    match key {
        VerifiedKey::UnknownFuture => Ok(None),
        VerifiedKey::MlDsa87(vk) => {
            let sig_bytes = base16ct::lower::decode_vec(sig_hex)
                .map_err(|_| VerifyError::InvalidSignatureFormat)?;
            if sig_bytes.len() != ML_DSA_87_SIGNATURE_LEN {
                return Err(VerifyError::InvalidSignatureFormat);
            }
            let sig = ml_dsa::Signature::<MlDsa87>::try_from(sig_bytes.as_slice())
                .map_err(|_| VerifyError::InvalidSignatureFormat)?;
            if vk.verify_with_context(pre_msg, &[], &sig) {
                Ok(Some(KeyScheme::MlDsa87V1.family()))
            } else {
                Ok(None)
            }
        }
        VerifiedKey::SlhDsaShake256s(vk) => {
            let sig_bytes = base16ct::lower::decode_vec(sig_hex)
                .map_err(|_| VerifyError::InvalidSignatureFormat)?;
            if sig_bytes.len() != SLH_DSA_SHAKE_256S_SIGNATURE_LEN {
                return Err(VerifyError::InvalidSignatureFormat);
            }
            let sig = slh_dsa::Signature::<Shake256s>::try_from(sig_bytes.as_slice())
                .map_err(|_| VerifyError::InvalidSignatureFormat)?;
            if vk.try_verify_with_context(pre_msg, &[], &sig).is_ok() {
                Ok(Some(KeyScheme::KpwmSlhDsaShake256sV1.family()))
            } else {
                Ok(None)
            }
        }
    }
}

/// Verify TUF role threshold and mandatory dual-family PQ multi-signature invariant
/// (`rules/release-signing.md` Section 2.1):
/// - `role.threshold >= 2`
/// - Zero duplicate `keyid` entries anywhere in `signatures` (hard-rejected)
/// - At least `role.threshold` valid signatures from distinct keys authorized in `role.keyids`
/// - Verified signatures MUST include at least one `Lattice` (`ML-DSA-87`) AND at least one
///   `HashBased` (`SLH-DSA-SHAKE-256s`) signature.
///
/// # Errors
/// Returns [`VerifyError::DuplicateSignatureKeyId`], [`VerifyError::InvalidSignatureFormat`],
/// [`VerifyError::InsufficientRoleThreshold`], or [`VerifyError::DualFamilyRequired`].
pub fn verify_role_signatures(
    canonical_signed: &[u8],
    signatures: &[SignatureEntry],
    role: &RoleSpec,
    keys: &BTreeMap<KeyId, VerifiedKey>,
) -> Result<(), VerifyError> {
    if role.threshold < 2 {
        return Err(VerifyError::InsufficientRoleThreshold);
    }

    // Hard-reject duplicate keyids anywhere in `signatures` (even unauthorized or unknown ones).
    let mut seen_sig_keyids = BTreeSet::new();
    for entry in signatures {
        if !seen_sig_keyids.insert(entry.keyid) {
            return Err(VerifyError::DuplicateSignatureKeyId);
        }
    }

    let pre_msg = build_tap21_v1_presign_message(canonical_signed);
    let mut valid_count: u64 = 0;
    let mut has_lattice = false;
    let mut has_hash_based = false;

    for entry in signatures {
        if !role.keyids.contains(&entry.keyid) {
            continue;
        }
        let Some(key) = keys.get(&entry.keyid) else {
            continue;
        };
        if let Some(family) = verify_single_signature(&pre_msg, key, &entry.sig)? {
            valid_count = valid_count.saturating_add(1);
            match family {
                PqFamily::Lattice => has_lattice = true,
                PqFamily::HashBased => has_hash_based = true,
            }
        }
    }

    if valid_count < role.threshold {
        return Err(VerifyError::InsufficientRoleThreshold);
    }
    if !has_lattice || !has_hash_based {
        return Err(VerifyError::DualFamilyRequired);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatch_rejects_each_legacy_and_empty_branch_independently() {
        for (kt, sc) in [
            ("", "fn-dsa-1024/1"),
            ("fn-dsa", ""),
            ("ed25519", "future-scheme/1"),
            ("future-kt", "ed25519-v1"),
            ("future-kt", "rsa-pss"),
            ("future-kt", "ecdsa-p256"),
            ("future-kt", "dsa-sha256"),
        ] {
            assert_eq!(
                dispatch_key_scheme(kt, sc),
                Err(VerifyError::UnsupportedKeyScheme),
                "expected UnsupportedKeyScheme for ({kt}, {sc})"
            );
        }
        assert_eq!(dispatch_key_scheme("fn-dsa", "fn-dsa-1024/1"), Ok(None));
    }

    #[test]
    fn verify_role_signatures_checks_threshold_less_than_two_and_above_two() {
        let kid = KeyId::parse(&"11".repeat(32)).unwrap();
        let keys = BTreeMap::new();

        let dup_sigs = vec![
            SignatureEntry {
                keyid: kid,
                sig: "aa".to_owned(),
            },
            SignatureEntry {
                keyid: kid,
                sig: "bb".to_owned(),
            },
        ];
        let role_t1 = RoleSpec {
            keyids: BTreeSet::from([kid]),
            threshold: 1,
        };
        assert_eq!(
            verify_role_signatures(b"{}", &dup_sigs, &role_t1, &keys),
            Err(VerifyError::InsufficientRoleThreshold)
        );

        let role_t3 = RoleSpec {
            keyids: BTreeSet::from([kid]),
            threshold: 3,
        };
        assert_eq!(
            verify_role_signatures(b"{}", &dup_sigs, &role_t3, &keys),
            Err(VerifyError::DuplicateSignatureKeyId)
        );
    }

    #[test]
    fn internal_parse_and_verify_match_external_rfc_and_independent_tap21_vectors() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../cases/release_verify/04_nist_acvp_and_interop_vectors.json");
        let raw = std::fs::read_to_string(path).unwrap();
        let doc: serde_json::Value = serde_json::from_str(&raw).unwrap();

        for rfc_vec in doc["rfc_spki_vectors"].as_array().unwrap() {
            let kt = rfc_vec["keytype"].as_str().unwrap();
            let sc = rfc_vec["scheme"].as_str().unwrap();
            let pem = rfc_vec["public_pem"].as_str().unwrap();
            let key = parse_verified_key(kt, sc, pem).unwrap();
            assert!(matches!(key, VerifiedKey::MlDsa87(_)));
        }

        for sig_vec in doc["independent_tap21_signature_vectors"]
            .as_array()
            .unwrap()
        {
            let id = sig_vec["id"].as_str().unwrap();
            let kt = sig_vec["keytype"].as_str().unwrap();
            let sc = sig_vec["scheme"].as_str().unwrap();
            let pem = sig_vec["public_pem"].as_str().unwrap();
            let payload =
                base16ct::lower::decode_vec(sig_vec["payload_hex"].as_str().unwrap()).unwrap();
            let sig_hex = sig_vec["signature_hex"].as_str().unwrap();
            let expected_valid = sig_vec["expected_valid"].as_bool().unwrap();

            let key = parse_verified_key(kt, sc, pem).unwrap();
            let pre_msg = build_tap21_v1_presign_message(&payload);
            let verified = verify_single_signature(&pre_msg, &key, sig_hex).unwrap();
            assert_eq!(
                verified.is_some(),
                expected_valid,
                "internal verify_single_signature mismatch for {id}"
            );
        }
    }
}

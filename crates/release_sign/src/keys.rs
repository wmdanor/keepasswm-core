use std::convert::Infallible;

use getrandom::rand_core::{TryCryptoRng, TryRng};
use keepasswm_core_release_verify::{
    KeyId, OID_ML_DSA_87, OID_SLH_DSA_SHAKE_256S, VerifyError, build_tap21_v1_presign_message,
    compute_keyid,
};
use ml_dsa::{Keypair as _, MlDsa87};
use pkcs8::der::Decode as _;
use pkcs8::der::pem::{self, LineEnding};
use pkcs8::{EncodePrivateKey, EncodePublicKey, PrivateKeyInfoRef};
use slh_dsa::Shake256s;
use zeroize::Zeroizing;

use crate::error::SignError;

const SLH_SK_LEN: usize = 128;

/// Policy v1 post-quantum signing schemes (`rules/release-signing.md` §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningScheme {
    /// FIPS 204 pure `ML-DSA-87` (`ml-dsa-87/1`).
    MlDsa87,
    /// FIPS 205 pure `SLH-DSA-SHAKE-256s` (`kpwm-slh-dsa-shake-256s/1`).
    SlhDsaShake256s,
}

impl SigningScheme {
    /// TUF `keytype` string.
    #[must_use]
    pub const fn keytype(self) -> &'static str {
        match self {
            Self::MlDsa87 => "ml-dsa",
            Self::SlhDsaShake256s => "kpwm-slh-dsa",
        }
    }

    /// TUF `scheme` string.
    #[must_use]
    pub const fn scheme(self) -> &'static str {
        match self {
            Self::MlDsa87 => "ml-dsa-87/1",
            Self::SlhDsaShake256s => "kpwm-slh-dsa-shake-256s/1",
        }
    }
}

/// Generated PQ keypair holding zeroizing PKCS#8 private PEM and validated SPKI public PEM.
pub struct GeneratedKeypair {
    /// Signing scheme.
    pub scheme: SigningScheme,
    /// Computed TUF `keyid`.
    pub keyid: KeyId,
    /// RFC 9881 / RFC 9909 `PUBLIC KEY` PEM string.
    pub public_pem: String,
    /// RFC 9881 / RFC 9909 `PRIVATE KEY` PKCS#8 PEM string (zeroized on drop).
    pub private_pem: Zeroizing<String>,
}

/// Validated TUF public key loaded from an SPKI PEM file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedPublicKey {
    /// Signing scheme.
    pub scheme: SigningScheme,
    /// Computed TUF `keyid`.
    pub keyid: KeyId,
    /// Canonical RFC 7468 LF SPKI PEM string emitted in `keyval.public`.
    pub public_pem: String,
}

/// Loaded PQ signing key whose inner secret material is zeroized on drop.
pub enum LoadedSigningKey {
    /// Pure FIPS 204 `ML-DSA-87` signing key (`ZeroizeOnDrop`).
    MlDsa87(Box<ml_dsa::SigningKey<MlDsa87>>, KeyId),
    /// Pure FIPS 205 `SLH-DSA-SHAKE-256s` signing key (`ZeroizeOnDrop`).
    SlhDsaShake256s(Box<slh_dsa::SigningKey<Shake256s>>, KeyId),
}

impl LoadedSigningKey {
    /// Return the TUF `keyid` derived from this signing key's canonical SPKI PEM.
    #[must_use]
    pub const fn keyid(&self) -> KeyId {
        match self {
            Self::MlDsa87(_, kid) | Self::SlhDsaShake256s(_, kid) => *kid,
        }
    }

    /// Sign OLPC Canonical JSON bytes using TAP 21 v1 68-byte framing and hedged PQ signing.
    ///
    /// # Errors
    /// Returns [`SignError::RngFailed`] or [`SignError::SigningFailed`].
    pub fn sign_canonical_signed(&self, canonical_signed: &[u8]) -> Result<String, SignError> {
        let pre = build_tap21_v1_presign_message(canonical_signed);
        match self {
            Self::MlDsa87(sk, _) => {
                let sig = sk
                    .expanded_key()
                    .sign_randomized(&pre, &[], &mut getrandom::SysRng)
                    .map_err(|_| SignError::SigningFailed)?;
                Ok(base16ct::lower::encode_string(&sig.encode()))
            }
            Self::SlhDsaShake256s(sk, _) => {
                let mut rnd = Zeroizing::new([0_u8; 32]);
                getrandom::fill(rnd.as_mut()).map_err(|_| SignError::RngFailed)?;
                let sig = sk
                    .try_sign_with_context(&pre, &[], Some(rnd.as_slice()))
                    .map_err(|_| SignError::SigningFailed)?;
                Ok(base16ct::lower::encode_string(&sig.to_bytes()))
            }
        }
    }
}

fn encode_pkcs8(sk: &impl EncodePrivateKey) -> Result<Zeroizing<String>, SignError> {
    sk.to_pkcs8_pem(LineEnding::LF)
        .map_err(|_| SignError::InvalidKeyFormat("PKCS#8 encode failed"))
}

fn spki_and_keyid(
    scheme: SigningScheme,
    pk: &impl EncodePublicKey,
) -> Result<(String, KeyId), SignError> {
    let pem = pk
        .to_public_key_pem(LineEnding::LF)
        .map_err(|_| SignError::InvalidKeyFormat("SPKI encode failed"))?;
    let kid = compute_keyid(scheme.keytype(), scheme.scheme(), &pem)?;
    Ok((pem, kid))
}

/// Generate a fresh PQ keypair using the OS CSPRNG (`getrandom`).
///
/// # Errors
/// Returns [`SignError::RngFailed`], [`SignError::InvalidKeyFormat`], or [`SignError::SelfVerifyFailed`].
pub fn generate_keypair(scheme: SigningScheme) -> Result<GeneratedKeypair, SignError> {
    let (private_pem, (public_pem, keyid)) = match scheme {
        SigningScheme::MlDsa87 => {
            let mut seed = Zeroizing::new([0_u8; 32]);
            getrandom::fill(seed.as_mut()).map_err(|_| SignError::RngFailed)?;
            let sk = ml_dsa::SigningKey::<MlDsa87>::from_seed((&*seed).into());
            (
                encode_pkcs8(&sk)?,
                spki_and_keyid(scheme, &sk.verifying_key())?,
            )
        }
        SigningScheme::SlhDsaShake256s => {
            let mut ent = Zeroizing::new([0_u8; 96]);
            getrandom::fill(ent.as_mut()).map_err(|_| SignError::RngFailed)?;
            let mut rng = PreFilledRng::new(ent);
            let sk = slh_dsa::SigningKey::<Shake256s>::new(&mut rng);
            rng.check_consumed()?;
            (encode_pkcs8(&sk)?, spki_and_keyid(scheme, sk.as_ref())?)
        }
    };
    Ok(GeneratedKeypair {
        scheme,
        keyid,
        public_pem,
        private_pem,
    })
}

/// Validate a public SPKI PEM against the expected Policy v1 scheme, normalize it to canonical
/// RFC 7468 LF PEM (matching [`decode_private_key_pem`]), and compute its TUF `keyid`.
///
/// # Errors
/// Returns [`SignError::SelfVerifyFailed`] if SPKI PEM, label, OID, absent parameters, or length is invalid.
pub fn load_public_key_pem(
    scheme: SigningScheme,
    public_pem: &str,
) -> Result<LoadedPublicKey, SignError> {
    let (label, der) =
        pem::decode_vec(public_pem.as_bytes()).map_err(|_| VerifyError::InvalidPublicKey)?;
    if label != "PUBLIC KEY" {
        return Err(VerifyError::InvalidPublicKey.into());
    }
    let canonical_pem = pem::encode_string("PUBLIC KEY", LineEnding::LF, &der)
        .map_err(|_| VerifyError::InvalidPublicKey)?;
    let keyid = compute_keyid(scheme.keytype(), scheme.scheme(), &canonical_pem)?;
    Ok(LoadedPublicKey {
        scheme,
        keyid,
        public_pem: canonical_pem,
    })
}

/// Strictly decode a PKCS#8 `PRIVATE KEY` PEM for `scheme`, enforcing PEM label, OID, absent
/// `AlgorithmIdentifier` parameters, and exact raw key length.
///
/// # Errors
/// Returns [`SignError::InvalidKeyFormat`] or [`SignError::SelfVerifyFailed`].
pub fn decode_private_key_pem(
    scheme: SigningScheme,
    private_pem: &str,
) -> Result<LoadedSigningKey, SignError> {
    let (label, der_raw) = pem::decode_vec(private_pem.as_bytes())
        .map_err(|_| SignError::InvalidKeyFormat("malformed PKCS#8 PEM"))?;
    let der = Zeroizing::new(der_raw);
    if label != "PRIVATE KEY" {
        return Err(SignError::InvalidKeyFormat("PEM label must be PRIVATE KEY"));
    }
    let pki = PrivateKeyInfoRef::from_der(&der)
        .map_err(|_| SignError::InvalidKeyFormat("malformed PKCS#8 DER"))?;
    if pki.algorithm.parameters.is_some() {
        return Err(SignError::InvalidKeyFormat("PKCS#8 parameters forbidden"));
    }
    match scheme {
        SigningScheme::MlDsa87 => {
            if pki.algorithm.oid != OID_ML_DSA_87 {
                return Err(SignError::InvalidKeyFormat("unexpected ML-DSA-87 OID"));
            }
            let sk = ml_dsa::SigningKey::<MlDsa87>::try_from(pki)
                .map_err(|_| SignError::InvalidKeyFormat("invalid ML-DSA-87 key"))?;
            let (_, kid) = spki_and_keyid(scheme, &sk.verifying_key())?;
            Ok(LoadedSigningKey::MlDsa87(Box::new(sk), kid))
        }
        SigningScheme::SlhDsaShake256s => {
            if pki.algorithm.oid != OID_SLH_DSA_SHAKE_256S {
                return Err(SignError::InvalidKeyFormat("unexpected SLH-DSA OID"));
            }
            if pki.private_key.as_bytes().len() != SLH_SK_LEN {
                return Err(SignError::InvalidKeyFormat("SLH-DSA key must be 128 bytes"));
            }
            let sk = slh_dsa::SigningKey::<Shake256s>::try_from(pki)
                .map_err(|_| SignError::InvalidKeyFormat("invalid SLH-DSA key"))?;
            let (_, kid) = spki_and_keyid(scheme, sk.as_ref())?;
            Ok(LoadedSigningKey::SlhDsaShake256s(Box::new(sk), kid))
        }
    }
}

struct PreFilledRng {
    bytes: Zeroizing<[u8; 96]>,
    offset: usize,
    exhausted: bool,
}

impl PreFilledRng {
    const fn new(bytes: Zeroizing<[u8; 96]>) -> Self {
        Self {
            bytes,
            offset: 0,
            exhausted: false,
        }
    }

    const fn check_consumed(&self) -> Result<(), SignError> {
        if self.exhausted || self.offset != 96 {
            return Err(SignError::RngFailed);
        }
        Ok(())
    }
}

impl TryRng for PreFilledRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0_u8; 4];
        self.try_fill_bytes(&mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0_u8; 8];
        self.try_fill_bytes(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        if let Some(end) = self.offset.checked_add(dst.len())
            && let Some(src) = self.bytes.get(self.offset..end)
        {
            dst.copy_from_slice(src);
            self.offset = end;
        } else {
            self.exhausted = true;
        }
        Ok(())
    }
}

impl TryCryptoRng for PreFilledRng {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefilled_rng_reads_bytes_and_fails_closed_on_underuse_or_exhaustion() {
        let mut buf = [0_u8; 96];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = u8::try_from(i).unwrap_or(0);
        }
        let mut rng = PreFilledRng::new(Zeroizing::new(buf));
        assert_eq!(rng.try_next_u32(), Ok(u32::from_le_bytes([0, 1, 2, 3])));
        assert_eq!(
            rng.try_next_u64(),
            Ok(u64::from_le_bytes([4, 5, 6, 7, 8, 9, 10, 11]))
        );
        let mut out = [0_u8; 4];
        assert_eq!(rng.try_fill_bytes(&mut out), Ok(()));
        assert_eq!(out, [12, 13, 14, 15]);
        // Partial consumption (< 96 bytes) must fail closed.
        assert!(!rng.exhausted);
        assert!(matches!(rng.check_consumed(), Err(SignError::RngFailed)));

        // Exact 96-byte consumption succeeds.
        let mut rest = [0_u8; 80];
        assert_eq!(rng.try_fill_bytes(&mut rest), Ok(()));
        assert_eq!(rng.offset, 96);
        assert!(!rng.exhausted);
        assert!(rng.check_consumed().is_ok());

        // Requesting > 96 bytes sets exhausted = true and fails closed even though offset == 96.
        let mut extra = [0_u8; 1];
        assert_eq!(rng.try_fill_bytes(&mut extra), Ok(()));
        assert!(rng.exhausted);
        assert!(matches!(rng.check_consumed(), Err(SignError::RngFailed)));

        // Single over-sized request (> 96 bytes from offset 0) also sets exhausted = true.
        let mut rng2 = PreFilledRng::new(Zeroizing::new(buf));
        let mut too_big = [0_u8; 97];
        assert_eq!(rng2.try_fill_bytes(&mut too_big), Ok(()));
        assert!(rng2.exhausted);
        assert!(matches!(rng2.check_consumed(), Err(SignError::RngFailed)));
    }
}

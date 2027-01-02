use std::fmt;
use std::io;

use keepasswm_core_release_verify::VerifyError;

/// Errors produced by `keepasswm-release-sign`.
///
/// Never embeds raw private key bytes or secret PEM material in error messages.
#[derive(Debug)]
pub enum SignError {
    /// Filesystem I/O failure (category + brief context, never secret content).
    Io {
        /// Static operation label.
        context: &'static str,
        /// Underlying I/O error kind.
        kind: io::ErrorKind,
    },
    /// Refused to read from or write through a symbolic link.
    SymlinkNotAllowed,
    /// Refused to read a private key file with group/world permissions (`mode & 0o077 != 0`).
    InsecureKeyPermissions,
    /// Input file exceeded its maximum allowed byte size.
    FileTooLarge,
    /// Input file or environment variable was not valid UTF-8.
    InvalidUtf8,
    /// Requested environment variable was unset or empty.
    MissingEnvVar,
    /// OS cryptographic random number generator failure.
    RngFailed,
    /// Invalid PKCS#8 private key or SPKI public key encoding, OID, or parameters.
    InvalidKeyFormat(&'static str),
    /// Cryptographic signing operation failed.
    SigningFailed,
    /// Invalid CLI/input argument or schema constraint violation.
    InvalidArgument(&'static str),
    /// Layer 1 `release_verify` self-verification failed before writing output.
    SelfVerifyFailed(VerifyError),
}

impl SignError {
    /// Construct an I/O error carrying only static context and `io::ErrorKind`.
    #[must_use]
    pub fn io(context: &'static str, err: &io::Error) -> Self {
        Self::Io {
            context,
            kind: err.kind(),
        }
    }
}

impl From<VerifyError> for SignError {
    fn from(value: VerifyError) -> Self {
        Self::SelfVerifyFailed(value)
    }
}

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { context, kind } => write!(f, "I/O error during {context}: {kind:?}"),
            Self::SymlinkNotAllowed => {
                f.write_str("symbolic links are not allowed for key or metadata paths")
            }
            Self::InsecureKeyPermissions => f.write_str(
                "private key file permissions are too open (must be 0600 / no group or world access)",
            ),
            Self::FileTooLarge => f.write_str("input file exceeds maximum allowed size"),
            Self::InvalidUtf8 => f.write_str("input is not valid UTF-8"),
            Self::MissingEnvVar => f.write_str("required signing key environment variable is unset or empty"),
            Self::RngFailed => f.write_str("OS cryptographic RNG failed"),
            Self::InvalidKeyFormat(detail) => write!(f, "invalid key format: {detail}"),
            Self::SigningFailed => f.write_str("post-quantum signature generation failed"),
            Self::InvalidArgument(detail) => write!(f, "invalid argument: {detail}"),
            Self::SelfVerifyFailed(err) => {
                write!(f, "self-verification failed before writing output: {err}")
            }
        }
    }
}

impl std::error::Error for SignError {}

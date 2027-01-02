use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::path::Path;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

use keepasswm_core_release_verify::Sha256Hex;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::error::SignError;

/// Maximum byte size accepted for a PEM key file or env var (64 KiB).
pub const MAX_PEM_BYTES: usize = 64 * 1024;

/// Permission mode for newly written files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileMode {
    /// Owner-only read/write (`0600` on Unix) for private keys.
    Private0600,
    /// Standard non-secret file (`0644` on Unix) for public keys and TUF JSON.
    Public0644,
}

/// Source for loading a signing private key PEM (local file or CI env var).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySource<'a> {
    /// Local PKCS#8 PEM file (checked for no symlink and `0600` on Unix).
    File(&'a Path),
    /// Environment variable containing the PKCS#8 PEM string.
    Env(&'a str),
}

/// Reject symbolic links at `path` (missing paths are allowed).
///
/// # Errors
/// Returns [`SignError::SymlinkNotAllowed`] if `path` is a symlink, or [`SignError::Io`].
pub fn reject_symlink(path: &Path) -> Result<(), SignError> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(SignError::SymlinkNotAllowed),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(SignError::io("symlink check", &e)),
    }
}

/// Read a private key PEM from a file or env callback into a zeroizing string.
///
/// # Errors
/// Fails closed on symlinks, open Unix perms (`mode & 0o077 != 0`), oversized inputs, or empty env.
pub fn read_private_key_with_env<F: Fn(&str) -> Option<String>>(
    source: KeySource<'_>,
    env_lookup: F,
) -> Result<Zeroizing<String>, SignError> {
    match source {
        KeySource::File(path) => read_private_key_file(path),
        KeySource::Env(var) => {
            if var.is_empty() {
                return Err(SignError::MissingEnvVar);
            }
            let val = Zeroizing::new(env_lookup(var).ok_or(SignError::MissingEnvVar)?);
            if val.trim().is_empty() {
                return Err(SignError::MissingEnvVar);
            }
            if val.len() > MAX_PEM_BYTES {
                return Err(SignError::FileTooLarge);
            }
            Ok(val)
        }
    }
}

/// Read a PKCS#8 private key PEM file into a pre-allocated zeroizing buffer, rejecting symlinks
/// and open perms without reallocating secret bytes on the heap.
///
/// # Errors
/// Returns [`SignError::SymlinkNotAllowed`], [`SignError::InsecureKeyPermissions`],
/// [`SignError::FileTooLarge`], [`SignError::InvalidUtf8`], or [`SignError::Io`].
pub fn read_private_key_file(path: &Path) -> Result<Zeroizing<String>, SignError> {
    let mut file = open_regular_file(path, "private key", true)?;
    let cap = MAX_PEM_BYTES
        .checked_add(1)
        .ok_or(SignError::FileTooLarge)?;
    let mut bytes = Zeroizing::new(vec![0_u8; cap]);
    let mut len = 0_usize;
    loop {
        let dst = bytes.get_mut(len..).ok_or(SignError::FileTooLarge)?;
        let n = file
            .read(dst)
            .map_err(|e| SignError::io("read private key", &e))?;
        if n == 0 {
            break;
        }
        len = len.checked_add(n).ok_or(SignError::FileTooLarge)?;
        if len > MAX_PEM_BYTES {
            return Err(SignError::FileTooLarge);
        }
    }
    bytes.truncate(len);
    match String::from_utf8(std::mem::take(&mut *bytes)) {
        Ok(text) => Ok(Zeroizing::new(text)),
        Err(err) => {
            let _ = Zeroizing::new(err.into_bytes());
            Err(SignError::InvalidUtf8)
        }
    }
}

/// Read a non-secret UTF-8 file (public PEM or TUF JSON) with symlink and size checks.
///
/// # Errors
/// Returns [`SignError::SymlinkNotAllowed`], [`SignError::FileTooLarge`], [`SignError::InvalidUtf8`],
/// or [`SignError::Io`].
pub fn read_bounded_utf8_file(path: &Path, max_bytes: usize) -> Result<String, SignError> {
    let file = open_regular_file(path, "input file", false)?;
    String::from_utf8(read_bounded_bytes(file, max_bytes)?).map_err(|_| SignError::InvalidUtf8)
}

fn open_regular_file(
    path: &Path,
    ctx: &'static str,
    require_0600: bool,
) -> Result<File, SignError> {
    reject_symlink(path)?;
    let file = File::open(path).map_err(|e| SignError::io(ctx, &e))?;
    let meta = file.metadata().map_err(|e| SignError::io(ctx, &e))?;
    if !meta.is_file() {
        return Err(SignError::InvalidArgument("path must be a regular file"));
    }
    #[cfg(unix)]
    if require_0600 && (meta.permissions().mode() & 0o077) != 0 {
        return Err(SignError::InsecureKeyPermissions);
    }
    #[cfg(not(unix))]
    let _ = require_0600;
    Ok(file)
}

fn read_bounded_bytes(file: File, max_bytes: usize) -> Result<Vec<u8>, SignError> {
    let limit = u64::try_from(max_bytes)
        .ok()
        .and_then(|v| v.checked_add(1))
        .ok_or(SignError::FileTooLarge)?;
    let mut buf = Vec::new();
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| SignError::io("read file", &e))?;
    if buf.len() > max_bytes {
        return Err(SignError::FileTooLarge);
    }
    Ok(buf)
}

/// Pre-validate an output path before generating or signing material so failures do not
/// leave partial outputs behind. Final writes still enforce symlink refusal and `create_new`.
///
/// # Errors
/// Returns [`SignError::SymlinkNotAllowed`], [`SignError::InvalidArgument`], or [`SignError::Io`].
pub fn precheck_output_path(path: &Path, overwrite: bool) -> Result<(), SignError> {
    if path.file_name().is_none() {
        return Err(SignError::InvalidArgument("output path must be a file"));
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SignError::SymlinkNotAllowed);
            }
            if meta.is_dir() {
                return Err(SignError::InvalidArgument("output path is a directory"));
            }
            if !overwrite {
                return Err(SignError::Io {
                    context: "create output",
                    kind: io::ErrorKind::AlreadyExists,
                });
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(SignError::io("check output", &e)),
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let _ = fs::metadata(parent).map_err(|e| SignError::io("check output parent", &e))?;
    Ok(())
}

/// Write bytes securely with symlink refusal, `create_new` exclusivity, or atomic temp+rename.
///
/// # Errors
/// Returns [`SignError::SymlinkNotAllowed`], [`SignError::RngFailed`], or [`SignError::Io`].
pub fn write_file_secure(
    path: &Path,
    bytes: &[u8],
    mode: FileMode,
    overwrite: bool,
) -> Result<(), SignError> {
    reject_symlink(path)?;
    let target = if overwrite {
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let mut nonce = [0_u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| SignError::RngFailed)?;
        let hex = base16ct::lower::encode_string(&nonce);
        parent.join(format!(".keepasswm-sign.tmp.{hex}"))
    } else {
        path.to_path_buf()
    };

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(match mode {
        FileMode::Private0600 => 0o600,
        FileMode::Public0644 => 0o644,
    });
    #[cfg(not(unix))]
    let _ = mode;

    let mut file = opts
        .open(&target)
        .map_err(|e| SignError::io("create output", &e))?;
    let res = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| SignError::io("write output", &e));
    drop(file);
    if let Err(err) = res {
        let _ = fs::remove_file(&target);
        return Err(err);
    }
    if overwrite
        && let Err(err) = reject_symlink(path).and_then(|()| {
            fs::rename(&target, path).map_err(|e| SignError::io("rename output", &e))
        })
    {
        let _ = fs::remove_file(&target);
        return Err(err);
    }
    Ok(())
}

/// Stream-hash an artifact file using a 64 KiB heap buffer and return `(byte_length, sha256)`.
///
/// # Errors
/// Returns [`SignError::SymlinkNotAllowed`], [`SignError::FileTooLarge`], or [`SignError::Io`].
pub fn hash_artifact_file(path: &Path) -> Result<(u64, Sha256Hex), SignError> {
    let mut file = open_regular_file(path, "artifact file", false)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; 65_536];
    let mut total: u64 = 0;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| SignError::io("read artifact", &e))?;
        if n == 0 {
            break;
        }
        hasher.update(buf.get(..n).ok_or(SignError::FileTooLarge)?);
        let n_u64 = u64::try_from(n).map_err(|_| SignError::FileTooLarge)?;
        total = total.checked_add(n_u64).ok_or(SignError::FileTooLarge)?;
    }
    let sha = Sha256Hex::parse(&base16ct::lower::encode_string(&hasher.finalize()))?;
    Ok((total, sha))
}

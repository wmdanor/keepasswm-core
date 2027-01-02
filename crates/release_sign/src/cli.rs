use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use keepasswm_core_release_verify::{
    Channel, MAX_ROOT_BYTES, MAX_TARGETS_BYTES, MonotonicBuild, Sha256Hex, TufVersion,
};
use serde_json::json;

use crate::error::SignError;
use crate::io_util::{
    FileMode, KeySource, MAX_PEM_BYTES, hash_artifact_file, precheck_output_path,
    read_bounded_utf8_file, read_private_key_with_env, write_file_secure,
};
use crate::keys::{
    LoadedSigningKey, SigningScheme, decode_private_key_pem, generate_keypair, load_public_key_pem,
};
use crate::tuf::{
    DEFAULT_FRESHNESS_EXPIRES_DAYS, DEFAULT_ROOT_EXPIRES_DAYS, DEFAULT_TARGETS_EXPIRES_DAYS,
    RolePublicKeys, TargetSpec, build_and_sign_freshness, build_and_sign_root,
    build_and_sign_targets, resolve_expires, resolve_now,
};

#[derive(Debug, Parser)]
#[command(name = "keepasswm-release-sign")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliScheme {
    #[value(name = "ml-dsa-87")]
    MlDsa87,
    #[value(name = "slh-dsa-shake-256s")]
    SlhDsaShake256s,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliChannel {
    Stable,
    Preview,
}

#[derive(Debug, Subcommand)]
enum Command {
    Keygen(KeygenArgs),
    SignRoot(SignRootArgs),
    SignTargets(SignTargetsArgs),
    SignFreshness(SignFreshnessArgs),
}

#[derive(Debug, Args)]
struct DualKeyArgs {
    #[arg(long)]
    mldsa_key_file: Option<PathBuf>,
    #[arg(long)]
    mldsa_key_env: Option<String>,
    #[arg(long)]
    slhdsa_key_file: Option<PathBuf>,
    #[arg(long)]
    slhdsa_key_env: Option<String>,
}

#[derive(Debug, Args)]
struct TimeArgs {
    #[arg(long)]
    expires: Option<String>,
    #[arg(long)]
    now: Option<String>,
}

#[derive(Debug, Args)]
struct KeygenArgs {
    #[arg(long, value_enum)]
    scheme: CliScheme,
    #[arg(long)]
    private_out: PathBuf,
    #[arg(long)]
    public_out: PathBuf,
    #[arg(long)]
    force: bool,
}

#[derive(Debug, Args)]
struct SignRootArgs {
    #[arg(long, value_enum)]
    channel: CliChannel,
    #[arg(long)]
    version: u64,
    #[arg(long, default_value_t = DEFAULT_ROOT_EXPIRES_DAYS, conflicts_with = "expires")]
    expires_days: u32,
    #[command(flatten)]
    time: TimeArgs,
    #[arg(long)]
    prev_root: Option<PathBuf>,
    #[arg(long)]
    root_mldsa_pub: PathBuf,
    #[arg(long)]
    root_slhdsa_pub: PathBuf,
    #[arg(long)]
    targets_mldsa_pub: PathBuf,
    #[arg(long)]
    targets_slhdsa_pub: PathBuf,
    #[arg(long)]
    snapshot_mldsa_pub: PathBuf,
    #[arg(long)]
    snapshot_slhdsa_pub: PathBuf,
    #[arg(long)]
    timestamp_mldsa_pub: PathBuf,
    #[arg(long)]
    timestamp_slhdsa_pub: PathBuf,
    #[command(flatten)]
    keys: DualKeyArgs,
    #[arg(long)]
    prev_mldsa_key_file: Option<PathBuf>,
    #[arg(long)]
    prev_mldsa_key_env: Option<String>,
    #[arg(long)]
    prev_slhdsa_key_file: Option<PathBuf>,
    #[arg(long)]
    prev_slhdsa_key_env: Option<String>,
    #[arg(long)]
    out: PathBuf,
    #[arg(long)]
    force: bool,
}

#[derive(Debug, Args)]
struct SignTargetsArgs {
    #[arg(long)]
    root: PathBuf,
    #[arg(long)]
    version: u64,
    #[arg(long, value_enum)]
    channel: CliChannel,
    #[arg(long)]
    target_path: String,
    #[arg(long)]
    artifact_file: PathBuf,
    #[arg(long)]
    repo: Option<String>,
    #[arg(long)]
    platform: String,
    #[arg(long)]
    artifact_kind: String,
    #[arg(long)]
    app_version: String,
    #[arg(long)]
    monotonic_build: u64,
    #[arg(long)]
    min_updater_version: Option<String>,
    #[arg(long)]
    android_package_id: Option<String>,
    #[arg(long)]
    android_version_code: Option<u64>,
    #[arg(long)]
    existing_targets: Option<PathBuf>,
    #[arg(long, default_value_t = DEFAULT_TARGETS_EXPIRES_DAYS, conflicts_with = "expires")]
    expires_days: u32,
    #[command(flatten)]
    time: TimeArgs,
    #[command(flatten)]
    keys: DualKeyArgs,
    #[arg(long)]
    out: PathBuf,
    #[arg(long)]
    force: bool,
}

#[derive(Debug, Args)]
struct SignFreshnessArgs {
    #[arg(long)]
    root: PathBuf,
    #[arg(long)]
    targets: PathBuf,
    #[arg(long)]
    snapshot_version: u64,
    #[arg(long)]
    timestamp_version: u64,
    #[arg(long, default_value_t = DEFAULT_FRESHNESS_EXPIRES_DAYS, conflicts_with = "expires")]
    expires_days: u32,
    #[command(flatten)]
    time: TimeArgs,
    #[arg(long)]
    snapshot_mldsa_key_file: Option<PathBuf>,
    #[arg(long)]
    snapshot_mldsa_key_env: Option<String>,
    #[arg(long)]
    snapshot_slhdsa_key_file: Option<PathBuf>,
    #[arg(long)]
    snapshot_slhdsa_key_env: Option<String>,
    #[arg(long)]
    timestamp_mldsa_key_file: Option<PathBuf>,
    #[arg(long)]
    timestamp_mldsa_key_env: Option<String>,
    #[arg(long)]
    timestamp_slhdsa_key_file: Option<PathBuf>,
    #[arg(long)]
    timestamp_slhdsa_key_env: Option<String>,
    #[arg(long)]
    snapshot_out: PathBuf,
    #[arg(long)]
    timestamp_out: PathBuf,
    #[arg(long)]
    force: bool,
}

/// Native binary entrypoint using `clap::Parser::parse()`.
pub fn run_main() -> ExitCode {
    match run_command(&Cli::parse().command, &|k| std::env::var(k).ok()) {
        Ok(summary) => {
            println!("{summary}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Parse CLI arguments and execute the subcommand using `env_lookup` for `--*-key-env` flags.
///
/// # Errors
/// Returns [`SignError`] on CLI argument, I/O, key format, signing, or self-verification errors.
pub fn run_from_args_with_env<I, T, F>(args: I, env_lookup: &F) -> Result<String, SignError>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
    F: Fn(&str) -> Option<String>,
{
    let cli = Cli::try_parse_from(args)
        .map_err(|_| SignError::InvalidArgument("invalid CLI arguments"))?;
    run_command(&cli.command, env_lookup)
}

fn run_command<F: Fn(&str) -> Option<String>>(cmd: &Command, env: &F) -> Result<String, SignError> {
    match cmd {
        Command::Keygen(a) => run_keygen(a),
        Command::SignRoot(a) => run_sign_root(a, env),
        Command::SignTargets(a) => run_sign_targets(a, env),
        Command::SignFreshness(a) => run_sign_freshness(a, env),
    }
}

const fn to_channel(c: CliChannel) -> Channel {
    match c {
        CliChannel::Stable => Channel::Stable,
        CliChannel::Preview => Channel::Preview,
    }
}

fn load_pubs(ml: &Path, slh: &Path) -> Result<RolePublicKeys, SignError> {
    let m = read_bounded_utf8_file(ml, MAX_PEM_BYTES)?;
    let s = read_bounded_utf8_file(slh, MAX_PEM_BYTES)?;
    Ok(RolePublicKeys {
        mldsa: load_public_key_pem(SigningScheme::MlDsa87, &m)?,
        slhdsa: load_public_key_pem(SigningScheme::SlhDsaShake256s, &s)?,
    })
}

fn load_key<F: Fn(&str) -> Option<String>>(
    scheme: SigningScheme,
    file: Option<&Path>,
    var: Option<&str>,
    env: &F,
) -> Result<LoadedSigningKey, SignError> {
    let src = match (file, var) {
        (Some(p), None) => KeySource::File(p),
        (None, Some(v)) => KeySource::Env(v),
        _ => return Err(SignError::InvalidArgument("provide key file or env")),
    };
    decode_private_key_pem(scheme, &read_private_key_with_env(src, env)?)
}

fn load_opt<F: Fn(&str) -> Option<String>>(
    scheme: SigningScheme,
    file: Option<&Path>,
    var: Option<&str>,
    env: &F,
) -> Result<Option<LoadedSigningKey>, SignError> {
    if file.is_none() && var.is_none() {
        Ok(None)
    } else {
        load_key(scheme, file, var, env).map(Some)
    }
}

impl DualKeyArgs {
    fn load<F: Fn(&str) -> Option<String>>(
        &self,
        env: &F,
    ) -> Result<[LoadedSigningKey; 2], SignError> {
        let ml = load_key(
            SigningScheme::MlDsa87,
            self.mldsa_key_file.as_deref(),
            self.mldsa_key_env.as_deref(),
            env,
        )?;
        let slh = load_key(
            SigningScheme::SlhDsaShake256s,
            self.slhdsa_key_file.as_deref(),
            self.slhdsa_key_env.as_deref(),
            env,
        )?;
        Ok([ml, slh])
    }
}

fn canonical_parent(path: &Path) -> std::io::Result<PathBuf> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::canonicalize(parent)
}

fn reject_colliding_paths(a: &Path, b: &Path) -> Result<(), SignError> {
    if a == b {
        return Err(SignError::InvalidArgument("output paths must be distinct"));
    }
    if let (Some(a_name), Some(b_name)) = (a.file_name(), b.file_name())
        && a_name == b_name
        && let (Ok(a_dir), Ok(b_dir)) = (canonical_parent(a), canonical_parent(b))
        && a_dir == b_dir
    {
        return Err(SignError::InvalidArgument("output paths must be distinct"));
    }
    Ok(())
}

fn reject_output_input_collisions(
    outputs: &[&Path],
    inputs: &[Option<&Path>],
) -> Result<(), SignError> {
    for out in outputs {
        for inp in inputs.iter().flatten() {
            reject_colliding_paths(out, inp)?;
        }
    }
    Ok(())
}

fn write_pub(path: &Path, raw: &str, overwrite: bool) -> Result<String, SignError> {
    write_file_secure(path, raw.as_bytes(), FileMode::Public0644, overwrite)?;
    Ok(Sha256Hex::digest_bytes(raw.as_bytes()).to_hex_string())
}

fn write_pair_with<F>(
    first_path: &Path,
    first_bytes: &[u8],
    first_mode: FileMode,
    force: bool,
    write_second: F,
) -> Result<(), SignError>
where
    F: FnOnce() -> Result<(), SignError>,
{
    write_file_secure(first_path, first_bytes, first_mode, force)?;
    if let Err(err) = write_second() {
        if !force {
            let _ = std::fs::remove_file(first_path);
        }
        return Err(err);
    }
    Ok(())
}

fn run_keygen(a: &KeygenArgs) -> Result<String, SignError> {
    reject_colliding_paths(&a.private_out, &a.public_out)?;
    precheck_output_path(&a.private_out, a.force)?;
    precheck_output_path(&a.public_out, a.force)?;
    let scheme = match a.scheme {
        CliScheme::MlDsa87 => SigningScheme::MlDsa87,
        CliScheme::SlhDsaShake256s => SigningScheme::SlhDsaShake256s,
    };
    let kp = generate_keypair(scheme)?;
    let (pv, pb) = (kp.private_pem.as_bytes(), kp.public_pem.as_bytes());
    write_pair_with(&a.private_out, pv, FileMode::Private0600, a.force, || {
        write_file_secure(&a.public_out, pb, FileMode::Public0644, a.force)
    })?;
    let kid = kp.keyid.as_sha256().to_hex_string();
    Ok(json!({ "keyid": kid, "keytype": scheme.keytype(), "scheme": scheme.scheme(), "public_pem_path": a.public_out.to_string_lossy() }).to_string())
}

fn run_sign_root<F: Fn(&str) -> Option<String>>(
    a: &SignRootArgs,
    env: &F,
) -> Result<String, SignError> {
    use SigningScheme::{MlDsa87 as ML, SlhDsaShake256s as SLH};
    reject_output_input_collisions(
        &[&a.out],
        &[
            a.prev_root.as_deref(),
            Some(&a.root_mldsa_pub),
            Some(&a.root_slhdsa_pub),
            Some(&a.targets_mldsa_pub),
            Some(&a.targets_slhdsa_pub),
            Some(&a.snapshot_mldsa_pub),
            Some(&a.snapshot_slhdsa_pub),
            Some(&a.timestamp_mldsa_pub),
            Some(&a.timestamp_slhdsa_pub),
            a.keys.mldsa_key_file.as_deref(),
            a.keys.slhdsa_key_file.as_deref(),
            a.prev_mldsa_key_file.as_deref(),
            a.prev_slhdsa_key_file.as_deref(),
        ],
    )?;
    precheck_output_path(&a.out, a.force)?;
    let (ch, ver) = (to_channel(a.channel), TufVersion::new(a.version)?);
    let now = resolve_now(a.time.now.as_deref())?;
    let exp = resolve_expires(now, a.time.expires.as_deref(), a.expires_days)?;
    let prev = a
        .prev_root
        .as_deref()
        .map(|p| read_bounded_utf8_file(p, MAX_ROOT_BYTES))
        .transpose()?;
    let [cur_ml, cur_slh] = a.keys.load(env)?;
    let lo =
        |s, f: &Option<PathBuf>, e: &Option<String>| load_opt(s, f.as_deref(), e.as_deref(), env);
    let p_ml = lo(ML, &a.prev_mldsa_key_file, &a.prev_mldsa_key_env)?;
    let p_slh = lo(SLH, &a.prev_slhdsa_key_file, &a.prev_slhdsa_key_env)?;
    if prev.is_none() && (p_ml.is_some() || p_slh.is_some()) {
        return Err(SignError::InvalidArgument(
            "prev root keys need --prev-root",
        ));
    }
    let mut signers = vec![&cur_ml, &cur_slh];
    signers.extend(p_ml.iter().chain(p_slh.iter()));
    let lp = load_pubs;
    let roles = [
        ("root", lp(&a.root_mldsa_pub, &a.root_slhdsa_pub)?),
        ("targets", lp(&a.targets_mldsa_pub, &a.targets_slhdsa_pub)?),
        (
            "snapshot",
            lp(&a.snapshot_mldsa_pub, &a.snapshot_slhdsa_pub)?,
        ),
        (
            "timestamp",
            lp(&a.timestamp_mldsa_pub, &a.timestamp_slhdsa_pub)?,
        ),
    ];
    let raw = build_and_sign_root(ver, now, &exp, prev.as_deref(), &roles, &signers)?;
    let sha = write_pub(&a.out, &raw, a.force)?;
    Ok(json!({ "channel": ch.as_str(), "version": ver.get(), "expires": exp, "sha256": sha, "out": a.out.to_string_lossy() }).to_string())
}

fn run_sign_targets<F: Fn(&str) -> Option<String>>(
    a: &SignTargetsArgs,
    env: &F,
) -> Result<String, SignError> {
    reject_output_input_collisions(
        &[&a.out],
        &[
            Some(&a.root),
            Some(&a.artifact_file),
            a.existing_targets.as_deref(),
            a.keys.mldsa_key_file.as_deref(),
            a.keys.slhdsa_key_file.as_deref(),
        ],
    )?;
    precheck_output_path(&a.out, a.force)?;
    let (ch, ver) = (to_channel(a.channel), TufVersion::new(a.version)?);
    let now = resolve_now(a.time.now.as_deref())?;
    let exp = resolve_expires(now, a.time.expires.as_deref(), a.expires_days)?;
    let repo = match &a.repo {
        Some(r) => r.clone(),
        None => a
            .target_path
            .split('/')
            .nth(1)
            .filter(|s| !s.is_empty())
            .ok_or(SignError::InvalidArgument("target-path needs 4 segments"))?
            .to_owned(),
    };
    let root = read_bounded_utf8_file(&a.root, MAX_ROOT_BYTES)?;
    let existing = a
        .existing_targets
        .as_deref()
        .map(|p| read_bounded_utf8_file(p, MAX_TARGETS_BYTES))
        .transpose()?;
    let (artifact_length, artifact_sha256) = hash_artifact_file(&a.artifact_file)?;
    let [ml, slh] = a.keys.load(env)?;
    let spec = TargetSpec {
        channel: ch,
        target_path: a.target_path.clone(),
        repo,
        platform: a.platform.clone(),
        artifact_kind: a.artifact_kind.clone(),
        app_version: a.app_version.clone(),
        monotonic_build: MonotonicBuild::new(a.monotonic_build)?,
        min_updater_version: a.min_updater_version.clone(),
        android_package_id: a.android_package_id.clone(),
        android_version_code: a.android_version_code,
        artifact_length,
        artifact_sha256,
    };
    let ex = existing.as_deref();
    let (raw, count) = build_and_sign_targets(&root, ex, ver, now, &exp, &spec, [&ml, &slh])?;
    let sha = write_pub(&a.out, &raw, a.force)?;
    Ok(json!({ "channel": ch.as_str(), "version": ver.get(), "expires": exp, "target_count": count, "length": raw.len(), "sha256": sha, "out": a.out.to_string_lossy() }).to_string())
}

fn run_sign_freshness<F: Fn(&str) -> Option<String>>(
    a: &SignFreshnessArgs,
    env: &F,
) -> Result<String, SignError> {
    use SigningScheme::{MlDsa87 as ML, SlhDsaShake256s as SLH};
    reject_colliding_paths(&a.snapshot_out, &a.timestamp_out)?;
    reject_output_input_collisions(
        &[&a.snapshot_out, &a.timestamp_out],
        &[
            Some(&a.root),
            Some(&a.targets),
            a.snapshot_mldsa_key_file.as_deref(),
            a.snapshot_slhdsa_key_file.as_deref(),
            a.timestamp_mldsa_key_file.as_deref(),
            a.timestamp_slhdsa_key_file.as_deref(),
        ],
    )?;
    precheck_output_path(&a.snapshot_out, a.force)?;
    precheck_output_path(&a.timestamp_out, a.force)?;
    let sv = TufVersion::new(a.snapshot_version)?;
    let tv = TufVersion::new(a.timestamp_version)?;
    let now = resolve_now(a.time.now.as_deref())?;
    let exp = resolve_expires(now, a.time.expires.as_deref(), a.expires_days)?;
    let root = read_bounded_utf8_file(&a.root, MAX_ROOT_BYTES)?;
    let targets = read_bounded_utf8_file(&a.targets, MAX_TARGETS_BYTES)?;
    let lk =
        |s, f: &Option<PathBuf>, e: &Option<String>| load_key(s, f.as_deref(), e.as_deref(), env);
    let sm = lk(ML, &a.snapshot_mldsa_key_file, &a.snapshot_mldsa_key_env)?;
    let ss = lk(SLH, &a.snapshot_slhdsa_key_file, &a.snapshot_slhdsa_key_env)?;
    let tm = lk(ML, &a.timestamp_mldsa_key_file, &a.timestamp_mldsa_key_env)?;
    let ts = lk(
        SLH,
        &a.timestamp_slhdsa_key_file,
        &a.timestamp_slhdsa_key_env,
    )?;
    let (s_raw, t_raw) =
        build_and_sign_freshness(&root, &targets, (sv, tv), now, &exp, [&sm, &ss], [&tm, &ts])?;
    write_pair_with(
        &a.snapshot_out,
        s_raw.as_bytes(),
        FileMode::Public0644,
        a.force,
        || {
            write_file_secure(
                &a.timestamp_out,
                t_raw.as_bytes(),
                FileMode::Public0644,
                a.force,
            )
        },
    )?;
    let s_sha = Sha256Hex::digest_bytes(s_raw.as_bytes()).to_hex_string();
    let t_sha = Sha256Hex::digest_bytes(t_raw.as_bytes()).to_hex_string();
    Ok(json!({ "snapshot_version": sv.get(), "timestamp_version": tv.get(), "expires": exp, "snapshot_sha256": s_sha, "timestamp_sha256": t_sha, "snapshot_out": a.snapshot_out.to_string_lossy(), "timestamp_out": a.timestamp_out.to_string_lossy() }).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_colliding_paths_catches_direct_and_canonical_aliases() {
        let mut n = [0_u8; 8];
        getrandom::fill(&mut n).unwrap();
        let d =
            std::env::temp_dir().join(format!("kpwm-paths-{}", base16ct::lower::encode_string(&n)));
        let sub = d.join("sub");
        std::fs::create_dir_all(&sub).unwrap();

        // Direct equality (even with nonexistent parent) is rejected.
        let missing = d.join("no-such-dir/same.out");
        assert!(matches!(
            reject_colliding_paths(&missing, &missing),
            Err(SignError::InvalidArgument(_))
        ));

        // Lexical alias resolving to the same parent + filename is rejected.
        let direct = d.join("same.out");
        let aliased = sub.join("../same.out");
        assert_ne!(direct, aliased);
        assert!(matches!(
            reject_colliding_paths(&direct, &aliased),
            Err(SignError::InvalidArgument(_))
        ));

        // Distinct filenames in same dir and same filename in distinct dirs are allowed.
        assert!(reject_colliding_paths(&d.join("a.out"), &d.join("b.out")).is_ok());
        assert!(reject_colliding_paths(&d.join("a.out"), &sub.join("a.out")).is_ok());

        // Bare filename resolves parent to "." without error.
        assert!(canonical_parent(Path::new("bare.out")).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn write_pair_with_cleans_up_first_output_only_without_force() {
        let mut n = [0_u8; 8];
        getrandom::fill(&mut n).unwrap();
        let d =
            std::env::temp_dir().join(format!("kpwm-pair-{}", base16ct::lower::encode_string(&n)));
        std::fs::create_dir_all(&d).unwrap();

        // Without --force: second-write failure removes the newly created first output.
        let clean = d.join("first-clean.out");
        let err = write_pair_with(&clean, b"first", FileMode::Public0644, false, || {
            Err(SignError::InvalidArgument("injected second write failure"))
        })
        .unwrap_err();
        assert!(matches!(err, SignError::InvalidArgument(_)));
        assert!(!clean.exists());

        // With --force: second-write failure preserves the first output instead of deleting it.
        let keep = d.join("first-keep.out");
        let err = write_pair_with(&keep, b"first", FileMode::Public0644, true, || {
            Err(SignError::InvalidArgument("injected second write failure"))
        })
        .unwrap_err();
        assert!(matches!(err, SignError::InvalidArgument(_)));
        assert_eq!(std::fs::read(&keep).unwrap(), b"first");

        // When both succeed, first output remains intact.
        let ok_first = d.join("first-ok.out");
        let ok_second = d.join("second-ok.out");
        write_pair_with(&ok_first, b"one", FileMode::Public0644, false, || {
            write_file_secure(&ok_second, b"two", FileMode::Public0644, false)
        })
        .unwrap();
        assert_eq!(std::fs::read(&ok_first).unwrap(), b"one");
        assert_eq!(std::fs::read(&ok_second).unwrap(), b"two");

        let _ = std::fs::remove_dir_all(&d);
    }
}

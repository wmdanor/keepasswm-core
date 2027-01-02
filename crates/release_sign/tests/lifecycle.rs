#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "End-to-end PQ signing and Layer 1 verification lifecycle tests"
)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;

use keepasswm_core_release_sign::cli::run_from_args_with_env;
use keepasswm_core_release_sign::error::SignError;
use keepasswm_core_release_sign::io_util::read_private_key_file;
use keepasswm_core_release_sign::keys::{LoadedSigningKey, SigningScheme, decode_private_key_pem};
use keepasswm_core_release_sign::tuf::{
    TargetSpec, build_and_sign_freshness, build_and_sign_targets, resolve_now,
};
use keepasswm_core_release_verify::{
    Channel, MAX_TARGETS_BYTES, MonotonicBuild, Sha256Hex, TargetExpectation, TufVersion,
    UnixSeconds, VerifyError, VerifyMetadataInput, VerifyRootChainInput, VerifyStatus,
    canonicalize_json_bytes, verify_artifact_bytes, verify_metadata, verify_root_chain,
    verify_targets_standalone,
};
use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_keepasswm-release-sign");
const NOW: &str = "2027-01-15T12:00:00Z";
const NOW_UNIX: i64 = 1_800_014_400;
const EXP: &str = "2047-01-01T00:00:00Z";
const DESK_BYTES: &[u8] = b"simulated-desktop-appimage-v1";
const DESK_V1: &str = "stable/keepasswm-desktop/2.8.0-wm.12/KeePassWM-2.8.0-wm.12-x86_64.AppImage";
const DESK_V2: &str = "stable/keepasswm-desktop/2.8.0-wm.13/KeePassWM-2.8.0-wm.13-x86_64.AppImage";
const APK_V1: &str = "stable/keepasswm-android/1.17.0-wm.12/KeePassWM-1.17.0-wm.12.apk";

fn temp_dir(tag: &str) -> PathBuf {
    let mut n = [0_u8; 8];
    getrandom::fill(&mut n).unwrap();
    let hex = base16ct::lower::encode_string(&n);
    let dir = std::env::temp_dir().join(format!("kpwm-sign-{tag}-{hex}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn s(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn run_cli(cmd: &str, envs: &[(&str, &str)]) -> Result<Value, SignError> {
    let mut args = vec!["keepasswm-release-sign"];
    args.extend(cmd.split_whitespace());
    let map: BTreeMap<&str, String> = envs.iter().map(|(k, v)| (*k, (*v).to_owned())).collect();
    let raw = run_from_args_with_env(args, &|k| map.get(k).cloned())?;
    Ok(serde_json::from_str(&raw).unwrap())
}

struct RoleFiles {
    ml_priv: PathBuf,
    ml_pub: PathBuf,
    slh_priv: PathBuf,
    slh_pub: PathBuf,
}

impl RoleFiles {
    fn sks(&self) -> [LoadedSigningKey; 2] {
        let m = read_private_key_file(&self.ml_priv).unwrap();
        let sl = read_private_key_file(&self.slh_priv).unwrap();
        [
            decode_private_key_pem(SigningScheme::MlDsa87, &m).unwrap(),
            decode_private_key_pem(SigningScheme::SlhDsaShake256s, &sl).unwrap(),
        ]
    }

    fn pub_flags(&self, role: &str) -> String {
        let (m, sl) = (s(&self.ml_pub), s(&self.slh_pub));
        format!("--{role}-mldsa-pub {m} --{role}-slhdsa-pub {sl}")
    }

    fn priv_flags(&self, prefix: &str) -> String {
        let (m, sl) = (s(&self.ml_priv), s(&self.slh_priv));
        format!("--{prefix}mldsa-key-file {m} --{prefix}slhdsa-key-file {sl}")
    }
}

fn gen_key(dir: &Path, name: &str, scheme: &str) -> (PathBuf, PathBuf) {
    let (pv, pb) = (
        dir.join(format!("{name}.priv")),
        dir.join(format!("{name}.pub")),
    );
    let (pvs, pbs) = (s(&pv), s(&pb));
    let sum = run_cli(
        &format!("keygen --scheme {scheme} --private-out {pvs} --public-out {pbs}"),
        &[],
    )
    .unwrap();
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(&pv).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(sum["keyid"].as_str().unwrap().len(), 64);
    (pv, pb)
}

fn gen_role(dir: &Path, name: &str) -> RoleFiles {
    let (ml_priv, ml_pub) = gen_key(dir, &format!("{name}_ml"), "ml-dsa-87");
    let (slh_priv, slh_pub) = gen_key(dir, &format!("{name}_slh"), "slh-dsa-shake-256s");
    RoleFiles {
        ml_priv,
        ml_pub,
        slh_priv,
        slh_pub,
    }
}

fn root_cmd(ver: &str, prev: Option<&Path>, [r, t, sn, ts]: [&RoleFiles; 4], out: &Path) -> String {
    let mut cmd = format!(
        "sign-root --channel stable --version {ver} --now {NOW} {} {} {} {} {} --out {}",
        r.pub_flags("root"),
        t.pub_flags("targets"),
        sn.pub_flags("snapshot"),
        ts.pub_flags("timestamp"),
        r.priv_flags(""),
        s(out)
    );
    if let Some(pr) = prev {
        let _ = write!(cmd, " --prev-root {}", s(pr));
    }
    cmd
}

struct SharedFx {
    root_k: RoleFiles,
    tgt_k: RoleFiles,
    snap_k: RoleFiles,
    ts_k: RoleFiles,
    root_v1_p: PathBuf,
    targets_v1_p: PathBuf,
    desk_art: PathBuf,
}

fn shared() -> &'static SharedFx {
    static FX: OnceLock<SharedFx> = OnceLock::new();
    FX.get_or_init(|| {
        let dir = temp_dir("shared");
        let (root_k, tgt_k) = (gen_role(&dir, "root"), gen_role(&dir, "tgt"));
        let (snap_k, ts_k) = (gen_role(&dir, "snap"), gen_role(&dir, "ts"));
        let root_v1_p = dir.join("1.root.json");
        let r1 = run_cli(
            &root_cmd("1", None, [&root_k, &tgt_k, &snap_k, &ts_k], &root_v1_p),
            &[],
        )
        .unwrap();
        assert_eq!(
            (&r1["channel"], &r1["version"]),
            (&Value::from("stable"), &Value::from(1))
        );

        let (desk_art, targets_v1_p) = (dir.join("app.AppImage"), dir.join("1.targets.json"));
        fs::write(&desk_art, DESK_BYTES).unwrap();
        let t_ml = fs::read_to_string(&tgt_k.ml_priv).unwrap();
        let t_slh = fs::read_to_string(&tgt_k.slh_priv).unwrap();
        let (rp, dp, tp) = (s(&root_v1_p), s(&desk_art), s(&targets_v1_p));
        let tcmd = format!(
            "sign-targets --root {rp} --version 1 --channel stable --target-path {DESK_V1} \
             --artifact-file {dp} --platform linux-x86_64 --artifact-kind appimage \
             --app-version 2.8.0-wm.12 --monotonic-build 42 --min-updater-version 2.8.0-wm.10 \
             --now {NOW} --mldsa-key-env T_ML --slhdsa-key-env T_SLH --out {tp}"
        );
        run_cli(&tcmd, &[("T_ML", &t_ml), ("T_SLH", &t_slh)]).unwrap();
        SharedFx {
            root_k,
            tgt_k,
            snap_k,
            ts_k,
            root_v1_p,
            targets_v1_p,
            desk_art,
        }
    })
}

fn verify_desk(
    root_v1: String,
    updates: Vec<String>,
    (ts_p, snap_p, tgts_p): (&Path, &Path, &Path),
    target_path: &str,
    inst_ver: &str,
    inst_build: u64,
) -> keepasswm_core_release_verify::VerifyMetadataOutput {
    let gsha = Sha256Hex::digest_bytes(root_v1.as_bytes());
    verify_metadata(&VerifyMetadataInput {
        now_utc: UnixSeconds::new(NOW_UNIX),
        channel: Channel::Stable,
        embedded_genesis_sha256: gsha,
        embedded_root_json: root_v1,
        cached_state: None,
        fetched_root_updates: updates,
        fetched_timestamp_json: fs::read_to_string(ts_p).unwrap(),
        fetched_snapshot_json: Some(fs::read_to_string(snap_p).unwrap()),
        fetched_targets_json: Some(fs::read_to_string(tgts_p).unwrap()),
        expected_target: TargetExpectation {
            target_path: target_path.to_owned(),
            repo: "keepasswm-desktop".to_owned(),
            platform: "linux-x86_64".to_owned(),
            artifact_kind: "appimage".to_owned(),
            installed_version: inst_ver.to_owned(),
            installed_monotonic_build: MonotonicBuild::new(inst_build).unwrap(),
            allow_same_version: false,
            android_package_id: None,
            installed_android_version_code: None,
        },
    })
    .unwrap()
}

#[test]
fn cli_binary_smoke_multitarget_and_v1_freshness_verify() {
    let (fx, d) = (shared(), temp_dir("v1"));
    let (bpriv, bpub) = (d.join("b.priv"), d.join("b.pub"));
    let kcmd = format!(
        "keygen --scheme ml-dsa-87 --private-out {} --public-out {}",
        s(&bpriv),
        s(&bpub)
    );
    let out = Command::new(BIN)
        .args(kcmd.split_whitespace())
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["scheme"],
        "ml-dsa-87/1"
    );
    let fail = Command::new(BIN)
        .args(["sign-root", "--channel", "stable"])
        .output()
        .unwrap();
    assert!(!fail.status.success());

    let (apk_art, multi_p) = (d.join("app.apk"), d.join("multi.targets.json"));
    fs::write(&apk_art, b"simulated-android-apk-v1").unwrap();
    let (rp, ex, ap, mp, tf) = (
        s(&fx.root_v1_p),
        s(&fx.targets_v1_p),
        s(&apk_art),
        s(&multi_p),
        fx.tgt_k.priv_flags(""),
    );
    let apk_cmd = format!(
        "sign-targets --root {rp} --existing-targets {ex} --version 1 --channel stable \
         --target-path {APK_V1} --artifact-file {ap} --platform android-arm64 --artifact-kind apk \
         --app-version 1.17.0-wm.12 --monotonic-build 42 --android-package-id io.github.wmdanor.keepasswm \
         --android-version-code 117012 --now {NOW} {tf} --out {mp}"
    );
    assert_eq!(run_cli(&apk_cmd, &[]).unwrap()["target_count"], 2);

    let (snap_p, stamp_p) = (d.join("1.snapshot.json"), d.join("timestamp.json"));
    let s_ml = fs::read_to_string(&fx.snap_k.ml_priv).unwrap();
    let s_slh = fs::read_to_string(&fx.snap_k.slh_priv).unwrap();
    let (tsf, snp, stp) = (fx.ts_k.priv_flags("timestamp-"), s(&snap_p), s(&stamp_p));
    let f_cmd = format!(
        "sign-freshness --root {rp} --targets {mp} --snapshot-version 1 --timestamp-version 1 \
         --now {NOW} --expires 2028-01-15T12:00:00Z --snapshot-mldsa-key-env S_ML \
         --snapshot-slhdsa-key-env S_SLH {tsf} --snapshot-out {snp} --timestamp-out {stp}"
    );
    run_cli(&f_cmd, &[("S_ML", &s_ml), ("S_SLH", &s_slh)]).unwrap();

    let r1 = fs::read_to_string(&fx.root_v1_p).unwrap();
    let v = verify_desk(
        r1,
        Vec::new(),
        (&stamp_p, &snap_p, &multi_p),
        DESK_V1,
        "2.8.0-wm.11",
        41,
    );
    let VerifyStatus::Verified(vt) = v.status else {
        panic!("expected Verified")
    };
    verify_artifact_bytes(vt.length, &vt.sha256, DESK_BYTES).unwrap();
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn root_rotation_v2_and_chain_verification() {
    let (fx, d) = (shared(), temp_dir("rot"));
    let (ml_priv, ml_pub) = gen_key(&d, "r2_ml", "ml-dsa-87");
    let root2_k = RoleFiles {
        ml_priv,
        ml_pub,
        slh_priv: fx.root_k.slh_priv.clone(),
        slh_pub: fx.root_k.slh_pub.clone(),
    };
    let (tgt2_k, r2_p) = (gen_role(&d, "tgt2"), d.join("2.root.json"));
    let roles = [&root2_k, &tgt2_k, &fx.snap_k, &fx.ts_k];

    let bad = format!(
        "{} --prev-mldsa-key-file {}",
        root_cmd("1", None, roles, &r2_p),
        s(&fx.root_k.ml_priv)
    );
    assert!(run_cli(&bad, &[]).is_err() && !r2_p.exists());
    let r2_cmd = format!(
        "{} {}",
        root_cmd("2", Some(&fx.root_v1_p), roles, &r2_p),
        fx.root_k.priv_flags("prev-")
    );
    run_cli(&r2_cmd, &[]).unwrap();

    let (t2_p, snap2_p, stamp2_p) = (
        d.join("2.targets.json"),
        d.join("2.snapshot.json"),
        d.join("2.timestamp.json"),
    );
    let (r2s, ds, t2s, t2f) = (s(&r2_p), s(&fx.desk_art), s(&t2_p), tgt2_k.priv_flags(""));
    let ok = format!(
        "sign-targets --root {r2s} --version 2 --channel stable --target-path {DESK_V2} \
         --artifact-file {ds} --platform linux-x86_64 --artifact-kind appimage \
         --app-version 2.8.0-wm.13 --monotonic-build 43 --now {NOW} {t2f} --out {t2s}"
    );
    run_cli(&ok, &[]).unwrap();

    let (snf, tsf, sn2, st2) = (
        fx.snap_k.priv_flags("snapshot-"),
        fx.ts_k.priv_flags("timestamp-"),
        s(&snap2_p),
        s(&stamp2_p),
    );
    let f2 = format!(
        "sign-freshness --root {r2s} --targets {t2s} --snapshot-version 2 --timestamp-version 2 \
         --now {NOW} {snf} {tsf} --snapshot-out {sn2} --timestamp-out {st2}"
    );
    run_cli(&f2, &[]).unwrap();

    let (r1, r2) = (
        fs::read_to_string(&fx.root_v1_p).unwrap(),
        fs::read_to_string(&r2_p).unwrap(),
    );
    let chain = verify_root_chain(&VerifyRootChainInput {
        now_utc: UnixSeconds::new(NOW_UNIX),
        expected_genesis_sha256: Sha256Hex::digest_bytes(r1.as_bytes()),
        genesis_root_json: r1.clone(),
        root_updates: vec![r2.clone()],
    })
    .unwrap();
    assert_eq!(chain.final_version.get(), 2);

    let v = verify_desk(
        r1,
        vec![r2],
        (&stamp2_p, &snap2_p, &t2_p),
        DESK_V2,
        "2.8.0-wm.12",
        42,
    );
    assert_eq!(v.root_version.get(), 2);
    assert!(matches!(v.status, VerifyStatus::Verified(_)));
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn self_verify_refuses_wrong_role_keys_before_write() {
    let (fx, d) = (shared(), temp_dir("wrong-role"));
    let bad_out = d.join("should-not-exist.targets.json");
    let (r1s, ds, rf, bo) = (
        s(&fx.root_v1_p),
        s(&fx.desk_art),
        fx.root_k.priv_flags(""),
        s(&bad_out),
    );
    let bad_t = format!(
        "sign-targets --root {r1s} --version 2 --channel stable --target-path {DESK_V2} \
         --artifact-file {ds} --platform linux-x86_64 --artifact-kind appimage \
         --app-version 2.8.0-wm.13 --monotonic-build 43 --now {NOW} {rf} --out {bo}"
    );
    assert!(run_cli(&bad_t, &[]).is_err() && !bad_out.exists());

    let (now, v1) = (resolve_now(Some(NOW)).unwrap(), TufVersion::new(1).unwrap());
    let ([tm, ts], [tsm, tss]) = (fx.tgt_k.sks(), fx.ts_k.sks());
    let (r1, t1) = (
        fs::read_to_string(&fx.root_v1_p).unwrap(),
        fs::read_to_string(&fx.targets_v1_p).unwrap(),
    );
    let bf = build_and_sign_freshness(&r1, &t1, (v1, v1), now, EXP, [&tm, &ts], [&tsm, &tss]);
    assert!(matches!(
        bf,
        Err(SignError::SelfVerifyFailed(
            VerifyError::InsufficientRoleThreshold
        ))
    ));
    let _ = fs::remove_dir_all(&d);
}

fn sign_raw_envelope(signed: &Value, signers: [&LoadedSigningKey; 2]) -> String {
    let bytes = serde_json::to_vec(signed).unwrap();
    let canon = canonicalize_json_bytes(&bytes, MAX_TARGETS_BYTES).unwrap();
    let sigs: Vec<Value> = signers
        .iter()
        .map(|sk| {
            json!({
                "keyid": sk.keyid().as_sha256().to_hex_string(),
                "sig": sk.sign_canonical_signed(&canon).unwrap(),
            })
        })
        .collect();
    serde_json::to_string(&json!({ "signatures": sigs, "signed": signed })).unwrap()
}

#[test]
fn existing_targets_requires_valid_signatures_channel_and_allows_expired_refresh() {
    let fx = shared();
    let r1 = fs::read_to_string(&fx.root_v1_p).unwrap();
    let t1 = fs::read_to_string(&fx.targets_v1_p).unwrap();
    let [tm, ts] = fx.tgt_k.sks();
    let [rm, rs] = fx.root_k.sks();
    let now = resolve_now(Some(NOW)).unwrap();
    let v2 = TufVersion::new(2).unwrap();

    let apk_spec = TargetSpec {
        channel: Channel::Stable,
        target_path: APK_V1.to_owned(),
        repo: "keepasswm-android".to_owned(),
        platform: "android-arm64".to_owned(),
        artifact_kind: "apk".to_owned(),
        app_version: "1.17.0-wm.12".to_owned(),
        monotonic_build: MonotonicBuild::new(42).unwrap(),
        min_updater_version: None,
        android_package_id: Some("io.github.wmdanor.keepasswm".to_owned()),
        android_version_code: Some(117_012),
        artifact_length: 12,
        artifact_sha256: Sha256Hex::digest_bytes(b"android-apk!"),
    };

    // 1. Tampered existing targets must fail closed with InsufficientRoleThreshold.
    let tampered = t1.replace("2.8.0-wm.12", "2.8.0-wm.99");
    let res = build_and_sign_targets(&r1, Some(&tampered), v2, now, EXP, &apk_spec, [&tm, &ts]);
    assert!(matches!(
        res,
        Err(SignError::SelfVerifyFailed(
            VerifyError::InsufficientRoleThreshold
        ))
    ));

    // 2. Unsigned existing targets must fail closed with InsufficientRoleThreshold.
    let mut unsigned_doc: Value = serde_json::from_str(&t1).unwrap();
    unsigned_doc["signatures"] = json!([]);
    let unsigned = serde_json::to_string(&unsigned_doc).unwrap();
    let res = build_and_sign_targets(&r1, Some(&unsigned), v2, now, EXP, &apk_spec, [&tm, &ts]);
    assert!(matches!(
        res,
        Err(SignError::SelfVerifyFailed(
            VerifyError::InsufficientRoleThreshold
        ))
    ));

    // 3. Wrong-key signed existing targets (signed with root keys instead of targets keys).
    let wrong_key = sign_raw_envelope(&unsigned_doc["signed"], [&rm, &rs]);
    let res = build_and_sign_targets(&r1, Some(&wrong_key), v2, now, EXP, &apk_spec, [&tm, &ts]);
    assert!(matches!(
        res,
        Err(SignError::SelfVerifyFailed(
            VerifyError::InsufficientRoleThreshold
        ))
    ));

    // 4. Wrong-channel existing targets (valid signed stable targets merged into preview build).
    let mut preview_spec = apk_spec.clone();
    preview_spec.channel = Channel::Preview;
    preview_spec.target_path = APK_V1.replacen("stable/", "preview/", 1);
    let res = build_and_sign_targets(&r1, Some(&t1), v2, now, EXP, &preview_spec, [&tm, &ts]);
    assert!(matches!(
        res,
        Err(SignError::SelfVerifyFailed(VerifyError::ChannelMismatch))
    ));

    // 5. Validly signed EXPIRED existing targets must be accepted for refresh/merge!
    let mut expired_signed = unsigned_doc["signed"].clone();
    expired_signed["expires"] = json!("2026-01-01T00:00:00Z");
    let expired_t = sign_raw_envelope(&expired_signed, [&tm, &ts]);
    assert_eq!(
        verify_targets_standalone(&r1, &expired_t, now),
        Err(VerifyError::TargetsExpired)
    );
    let (refreshed, count) =
        build_and_sign_targets(&r1, Some(&expired_t), v2, now, EXP, &apk_spec, [&tm, &ts]).unwrap();
    assert_eq!(count, 2);
    assert_eq!(verify_targets_standalone(&r1, &refreshed, now), Ok(v2));
}

fn raw_target(ch: &str, repo: &str, ver: &str, android: bool, sha: &str) -> Value {
    json!({
        "custom": {
            "android_package_id": if android { Value::from("io.github.wmdanor.keepasswm") } else { Value::Null },
            "android_version_code": if android { Value::from(117_012_u64) } else { Value::Null },
            "artifact_kind": if android { "apk" } else { "appimage" },
            "channel": ch,
            "min_updater_version": null,
            "monotonic_build": 42,
            "platform": if android { "android-arm64" } else { "linux-x86_64" },
            "repo": repo,
            "version": ver,
        },
        "hashes": { "sha256": sha },
        "length": 8,
    })
}

#[test]
fn sign_freshness_validates_all_targets_beyond_first() {
    let fx = shared();
    let r1 = fs::read_to_string(&fx.root_v1_p).unwrap();
    let ([tm, ts], [sm, ss], [tsm, tss]) = (fx.tgt_k.sks(), fx.snap_k.sks(), fx.ts_k.sks());
    let (now, v1) = (resolve_now(Some(NOW)).unwrap(), TufVersion::new(1).unwrap());
    let sha = Sha256Hex::digest_bytes(b"artifact").to_hex_string();

    // Target 1 (lexicographically first) is valid; Target 2 has invalid SemVer.
    let bad_semver = sign_raw_envelope(
        &json!({
            "_type": "targets", "expires": EXP, "spec_version": "1.0.37", "version": 1,
            "targets": {
                APK_V1: raw_target("stable", "keepasswm-android", "1.17.0-wm.12", true, &sha),
                DESK_V1: raw_target("stable", "keepasswm-desktop", "not-a-semver", false, &sha),
            },
        }),
        [&tm, &ts],
    );
    let res = build_and_sign_freshness(
        &r1,
        &bad_semver,
        (v1, v1),
        now,
        EXP,
        [&sm, &ss],
        [&tsm, &tss],
    );
    assert!(matches!(
        res,
        Err(SignError::SelfVerifyFailed(VerifyError::InvalidSemver))
    ));

    // Target 1 (preview/...) is valid; Target 2 (stable/...) mixes channels.
    let preview_apk = APK_V1.replacen("stable/", "preview/", 1);
    let mixed = sign_raw_envelope(
        &json!({
            "_type": "targets", "expires": EXP, "spec_version": "1.0.37", "version": 1,
            "targets": {
                preview_apk: raw_target("preview", "keepasswm-android", "1.17.0-wm.12", true, &sha),
                DESK_V1: raw_target("stable", "keepasswm-desktop", "2.8.0-wm.12", false, &sha),
            },
        }),
        [&tm, &ts],
    );
    let res = build_and_sign_freshness(&r1, &mixed, (v1, v1), now, EXP, [&sm, &ss], [&tsm, &tss]);
    assert!(matches!(
        res,
        Err(SignError::SelfVerifyFailed(VerifyError::ChannelMismatch))
    ));
}

#[test]
fn genesis_from_variant_public_pems_works_with_sign_targets() {
    let (fx, d) = (shared(), temp_dir("pem-variants"));
    let root_ml_pre = d.join("root_ml_pre.pub");
    let tgt_ml_nonl = d.join("tgt_ml_nonl.pub");
    let tgt_slh_crlf = d.join("tgt_slh_crlf.pub");
    let snap_ml_cr = d.join("snap_ml_cr.pub");

    fs::write(
        &root_ml_pre,
        format!(
            "Copied from KeePassWM vault\n{}",
            fs::read_to_string(&fx.root_k.ml_pub).unwrap()
        ),
    )
    .unwrap();
    fs::write(
        &tgt_ml_nonl,
        fs::read_to_string(&fx.tgt_k.ml_pub)
            .unwrap()
            .trim_end_matches('\n'),
    )
    .unwrap();
    fs::write(
        &tgt_slh_crlf,
        fs::read_to_string(&fx.tgt_k.slh_pub)
            .unwrap()
            .replace('\n', "\r\n"),
    )
    .unwrap();
    fs::write(
        &snap_ml_cr,
        fs::read_to_string(&fx.snap_k.ml_pub)
            .unwrap()
            .replace('\n', "\r"),
    )
    .unwrap();

    let norm_root = d.join("1.root.json");
    let cmd = format!(
        "sign-root --channel stable --version 1 --now {NOW} \
         --root-mldsa-pub {} --root-slhdsa-pub {} \
         --targets-mldsa-pub {} --targets-slhdsa-pub {} \
         --snapshot-mldsa-pub {} --snapshot-slhdsa-pub {} \
         --timestamp-mldsa-pub {} --timestamp-slhdsa-pub {} \
         {} --out {}",
        s(&root_ml_pre),
        s(&fx.root_k.slh_pub),
        s(&tgt_ml_nonl),
        s(&tgt_slh_crlf),
        s(&snap_ml_cr),
        s(&fx.snap_k.slh_pub),
        s(&fx.ts_k.ml_pub),
        s(&fx.ts_k.slh_pub),
        fx.root_k.priv_flags(""),
        s(&norm_root),
    );
    run_cli(&cmd, &[]).unwrap();

    // All keyval.public entries in the signed root must be canonical LF PEM.
    let doc: Value = serde_json::from_str(&fs::read_to_string(&norm_root).unwrap()).unwrap();
    for key in doc["signed"]["keys"].as_object().unwrap().values() {
        let pem = key["keyval"]["public"].as_str().unwrap();
        assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
        assert!(pem.ends_with('\n'));
        assert!(!pem.contains('\r'));
    }

    // sign-targets with the matching private keys MUST succeed against this genesis root.
    let out_t = d.join("1.targets.json");
    let tcmd = format!(
        "sign-targets --root {} --version 1 --channel stable --target-path {DESK_V1} \
         --artifact-file {} --platform linux-x86_64 --artifact-kind appimage \
         --app-version 2.8.0-wm.12 --monotonic-build 42 --now {NOW} {} --out {}",
        s(&norm_root),
        s(&fx.desk_art),
        fx.tgt_k.priv_flags(""),
        s(&out_t),
    );
    run_cli(&tcmd, &[]).unwrap();
    assert!(out_t.exists());
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn existing_targets_rejects_version_build_and_hash_regressions() {
    let fx = shared();
    let r1 = fs::read_to_string(&fx.root_v1_p).unwrap();
    let [tm, ts] = fx.tgt_k.sks();
    let now = resolve_now(Some(NOW)).unwrap();
    let v4 = TufVersion::new(4).unwrap();
    let v5 = TufVersion::new(5).unwrap();
    let v6 = TufVersion::new(6).unwrap();

    let base_spec = TargetSpec {
        channel: Channel::Stable,
        target_path: DESK_V1.to_owned(),
        repo: "keepasswm-desktop".to_owned(),
        platform: "linux-x86_64".to_owned(),
        artifact_kind: "appimage".to_owned(),
        app_version: "2.8.0-wm.12".to_owned(),
        monotonic_build: MonotonicBuild::new(42).unwrap(),
        min_updater_version: None,
        android_package_id: None,
        android_version_code: None,
        artifact_length: u64::try_from(DESK_BYTES.len()).unwrap(),
        artifact_sha256: Sha256Hex::digest_bytes(DESK_BYTES),
    };
    let (v5_targets, _) =
        build_and_sign_targets(&r1, None, v5, now, EXP, &base_spec, [&tm, &ts]).unwrap();

    let apk_spec = TargetSpec {
        channel: Channel::Stable,
        target_path: APK_V1.to_owned(),
        repo: "keepasswm-android".to_owned(),
        platform: "android-arm64".to_owned(),
        artifact_kind: "apk".to_owned(),
        app_version: "1.17.0-wm.12".to_owned(),
        monotonic_build: MonotonicBuild::new(42).unwrap(),
        min_updater_version: None,
        android_package_id: Some("io.github.wmdanor.keepasswm".to_owned()),
        android_version_code: Some(117_012),
        artifact_length: 12,
        artifact_sha256: Sha256Hex::digest_bytes(b"android-apk!"),
    };

    // Lower targets version rejected; equal version for second artifact accepted.
    assert!(matches!(
        build_and_sign_targets(&r1, Some(&v5_targets), v4, now, EXP, &apk_spec, [&tm, &ts]),
        Err(SignError::InvalidArgument(_))
    ));
    let (_, count) =
        build_and_sign_targets(&r1, Some(&v5_targets), v5, now, EXP, &apk_spec, [&tm, &ts])
            .unwrap();
    assert_eq!(count, 2);

    // Non-increasing monotonic_build in same product line rejected; strictly higher accepted.
    let mut next_desk = base_spec.clone();
    next_desk.target_path = DESK_V2.to_owned();
    next_desk.app_version = "2.8.0-wm.13".to_owned();
    for bad_build in [1, 42] {
        next_desk.monotonic_build = MonotonicBuild::new(bad_build).unwrap();
        assert!(matches!(
            build_and_sign_targets(&r1, Some(&v5_targets), v6, now, EXP, &next_desk, [&tm, &ts]),
            Err(SignError::InvalidArgument(_))
        ));
    }
    next_desk.monotonic_build = MonotonicBuild::new(43).unwrap();
    let (_, count) =
        build_and_sign_targets(&r1, Some(&v5_targets), v6, now, EXP, &next_desk, [&tm, &ts])
            .unwrap();
    assert_eq!(count, 2);

    // Replacing an existing target path with different bytes / SHA-256 rejected.
    let mut tampered_same_path = base_spec;
    tampered_same_path.artifact_sha256 = Sha256Hex::digest_bytes(b"different-bytes-same-path");
    assert!(matches!(
        build_and_sign_targets(
            &r1,
            Some(&v5_targets),
            v6,
            now,
            EXP,
            &tampered_same_path,
            [&tm, &ts]
        ),
        Err(SignError::InvalidArgument(_))
    ));
}

#[test]
fn sign_root_and_targets_refuse_overwrite_without_force_and_block_collisions() {
    let (fx, d) = (shared(), temp_dir("overwrite-rt"));
    let orig_root_key = fs::read(&fx.root_k.ml_priv).unwrap();
    let orig_tgt_key = fs::read(&fx.tgt_k.ml_priv).unwrap();

    let root_out = d.join("existing.root.json");
    fs::write(&root_out, b"keep-root").unwrap();
    let r_cmd = root_cmd(
        "1",
        None,
        [&fx.root_k, &fx.tgt_k, &fx.snap_k, &fx.ts_k],
        &root_out,
    );
    assert!(matches!(
        run_cli(&r_cmd, &[]),
        Err(SignError::Io {
            kind: std::io::ErrorKind::AlreadyExists,
            ..
        })
    ));
    assert_eq!(fs::read(&root_out).unwrap(), b"keep-root");
    run_cli(&format!("{r_cmd} --force"), &[]).unwrap();
    assert_ne!(fs::read(&root_out).unwrap(), b"keep-root");

    let r_collide = format!(
        "{} --force",
        root_cmd(
            "1",
            None,
            [&fx.root_k, &fx.tgt_k, &fx.snap_k, &fx.ts_k],
            &fx.root_k.ml_priv
        )
    );
    assert!(matches!(
        run_cli(&r_collide, &[]),
        Err(SignError::InvalidArgument(_))
    ));
    assert_eq!(fs::read(&fx.root_k.ml_priv).unwrap(), orig_root_key);

    let tgt_out = d.join("existing.targets.json");
    fs::write(&tgt_out, b"keep-targets").unwrap();
    let t_base = format!(
        "sign-targets --root {} --version 1 --channel stable --target-path {DESK_V1} \
         --artifact-file {} --platform linux-x86_64 --artifact-kind appimage \
         --app-version 2.8.0-wm.12 --monotonic-build 42 --now {NOW} {}",
        s(&fx.root_v1_p),
        s(&fx.desk_art),
        fx.tgt_k.priv_flags(""),
    );
    assert!(matches!(
        run_cli(&format!("{t_base} --out {}", s(&tgt_out)), &[]),
        Err(SignError::Io {
            kind: std::io::ErrorKind::AlreadyExists,
            ..
        })
    ));
    assert_eq!(fs::read(&tgt_out).unwrap(), b"keep-targets");
    run_cli(&format!("{t_base} --out {} --force", s(&tgt_out)), &[]).unwrap();
    assert_ne!(fs::read(&tgt_out).unwrap(), b"keep-targets");

    for colliding in [&fx.tgt_k.ml_priv, &fx.root_v1_p, &fx.desk_art] {
        assert!(matches!(
            run_cli(&format!("{t_base} --out {} --force", s(colliding)), &[]),
            Err(SignError::InvalidArgument(_))
        ));
    }
    assert_eq!(fs::read(&fx.tgt_k.ml_priv).unwrap(), orig_tgt_key);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn sign_freshness_refuses_overwrite_without_force_blocks_collisions_and_cleans_up() {
    let (fx, d) = (shared(), temp_dir("overwrite-fresh"));
    let orig_snap_key = fs::read(&fx.snap_k.ml_priv).unwrap();
    let (snap_out, ts_out) = (d.join("snap.json"), d.join("ts.json"));
    fs::write(&ts_out, b"keep-ts").unwrap();
    let f_base = format!(
        "sign-freshness --root {} --targets {} --snapshot-version 1 --timestamp-version 1 \
         --now {NOW} {} {}",
        s(&fx.root_v1_p),
        s(&fx.targets_v1_p),
        fx.snap_k.priv_flags("snapshot-"),
        fx.ts_k.priv_flags("timestamp-"),
    );
    assert!(matches!(
        run_cli(
            &format!(
                "{f_base} --snapshot-out {} --timestamp-out {}",
                s(&snap_out),
                s(&ts_out)
            ),
            &[]
        ),
        Err(SignError::Io {
            kind: std::io::ErrorKind::AlreadyExists,
            ..
        })
    ));
    assert!(!snap_out.exists());
    assert_eq!(fs::read(&ts_out).unwrap(), b"keep-ts");

    run_cli(
        &format!(
            "{f_base} --snapshot-out {} --timestamp-out {} --force",
            s(&snap_out),
            s(&ts_out)
        ),
        &[],
    )
    .unwrap();
    assert!(snap_out.exists());
    assert_ne!(fs::read(&ts_out).unwrap(), b"keep-ts");

    for (so, to) in [
        (&fx.snap_k.ml_priv, &d.join("other-ts.json")),
        (&d.join("other-snap.json"), &fx.targets_v1_p),
    ] {
        assert!(matches!(
            run_cli(
                &format!(
                    "{f_base} --snapshot-out {} --timestamp-out {} --force",
                    s(so),
                    s(to)
                ),
                &[]
            ),
            Err(SignError::InvalidArgument(_))
        ));
    }
    assert_eq!(fs::read(&fx.snap_k.ml_priv).unwrap(), orig_snap_key);

    #[cfg(unix)]
    {
        let ro_dir = d.join("ro-fresh");
        fs::create_dir_all(&ro_dir).unwrap();
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();
        let probe = ro_dir.join(".write-probe");
        let ro_enforced = match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe)
        {
            Ok(_) => {
                let _ = fs::remove_file(&probe);
                false
            }
            Err(_) => true,
        };
        if ro_enforced {
            let (clean_snap, ro_ts) = (d.join("clean-snap.json"), ro_dir.join("ts.json"));
            let cmd = format!(
                "{f_base} --snapshot-out {} --timestamp-out {}",
                s(&clean_snap),
                s(&ro_ts)
            );
            assert!(run_cli(&cmd, &[]).is_err());
            assert!(!clean_snap.exists());
            assert!(run_cli(&format!("{cmd} --force"), &[]).is_err());
            assert!(clean_snap.exists());
        }
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let _ = fs::remove_dir_all(&d);
}

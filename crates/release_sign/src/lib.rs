#![forbid(unsafe_code)]

//! Layer 2 offline key generation and TUF v1.0.37 dual-family post-quantum metadata signing
//! library and CLI (`keepasswm-release-sign`), implementing
//! [`rules/release-signing.md`](../../rules/release-signing.md).
//!
//! Strictly isolated from Layer 1 (`crates/release_verify`): Layer 2 depends on Layer 1 for
//! OLPC Canonical JSON, TAP 21 v1 68-byte framing, RFC 9881/9909 SPKI validation, and full
//! self-verification of every signed bundle strictly before writing output files.

pub mod cli;
pub mod error;
pub mod io_util;
pub mod keys;
pub mod tuf;

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "Fast zero-SLH-DSA unit tests for fail-fast mutation coverage"
)]
mod fast_tests {
    use std::fs;
    use std::io;
    #[cfg(unix)]
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::path::{Path, PathBuf};

    use keepasswm_core_release_verify::{
        Channel, MonotonicBuild, Sha256Hex, TufVersion, VerifyError,
    };

    use crate::cli::run_from_args_with_env;
    use crate::error::SignError;
    use crate::io_util::{
        FileMode, KeySource, MAX_PEM_BYTES, hash_artifact_file, precheck_output_path,
        read_bounded_utf8_file, read_private_key_file, read_private_key_with_env, reject_symlink,
        write_file_secure,
    };
    use crate::keys::{
        SigningScheme::{MlDsa87 as ML, SlhDsaShake256s as SLH},
        decode_private_key_pem, generate_keypair, load_public_key_pem,
    };
    use crate::tuf::{
        RolePublicKeys, TargetSpec, build_and_sign_root, build_and_sign_targets, resolve_expires,
        resolve_now,
    };

    const NOW: &str = "2027-01-15T12:00:00Z";
    const EXP: &str = "2047-01-01T00:00:00Z";

    fn tmp(tag: &str) -> PathBuf {
        let mut n = [0_u8; 8];
        getrandom::fill(&mut n).unwrap();
        let d = std::env::temp_dir().join(format!(
            "kpwm-fast-{tag}-{}",
            base16ct::lower::encode_string(&n)
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn inv<T>(r: Result<T, SignError>) {
        assert!(matches!(r.err().unwrap(), SignError::InvalidArgument(_)));
    }

    fn sv<T>(r: Result<T, SignError>, e: VerifyError) {
        assert!(matches!(r.err().unwrap(), SignError::SelfVerifyFailed(x) if x == e));
    }

    #[test]
    fn io_bounds_symlinks_perms_hash_and_key_formats() {
        let d = tmp("io");
        let (ml, slh) = (
            generate_keypair(ML).unwrap(),
            generate_keypair(SLH).unwrap(),
        );
        let open = d.join("open.priv");
        write_file_secure(
            &open,
            ml.private_pem.as_bytes(),
            FileMode::Public0644,
            false,
        )
        .unwrap();
        assert!(matches!(
            reject_symlink(&open.join("c")),
            Err(SignError::Io { .. })
        ));
        #[cfg(unix)]
        {
            fs::set_permissions(&open, fs::Permissions::from_mode(0o644)).unwrap();
            let err = read_private_key_file(&open).unwrap_err();
            assert!(matches!(err, SignError::InsecureKeyPermissions));
            assert_ne!(err.to_string(), "");
            let link = d.join("link.priv");
            symlink(&open, &link).unwrap();
            let r = read_private_key_file(&link);
            let w = write_file_secure(&link, b"x", FileMode::Public0644, true);
            assert!(matches!(r, Err(SignError::SymlinkNotAllowed)));
            assert!(matches!(w, Err(SignError::SymlinkNotAllowed)));
        }
        let exact = d.join("exact.txt");
        write_file_secure(&exact, b"abcd", FileMode::Public0644, false).unwrap();
        assert_eq!(read_bounded_utf8_file(&exact, 4).unwrap(), "abcd");
        assert!(matches!(
            read_bounded_utf8_file(&exact, 3),
            Err(SignError::FileTooLarge)
        ));
        let (len, sha) = hash_artifact_file(&exact).unwrap();
        assert_eq!((len, sha), (4, Sha256Hex::digest_bytes(b"abcd")));

        // L4: pre-allocated private key reader accepts exact MAX_PEM_BYTES, rejects MAX_PEM_BYTES+1 and invalid UTF-8.
        let priv_ok = d.join("max.priv");
        let priv_over = d.join("over.priv");
        let priv_bad_utf8 = d.join("badutf8.priv");
        write_file_secure(
            &priv_ok,
            &vec![b'a'; MAX_PEM_BYTES],
            FileMode::Private0600,
            false,
        )
        .unwrap();
        write_file_secure(
            &priv_over,
            &vec![b'a'; MAX_PEM_BYTES + 1],
            FileMode::Private0600,
            false,
        )
        .unwrap();
        write_file_secure(&priv_bad_utf8, &[0xff, 0xfe], FileMode::Private0600, false).unwrap();
        assert_eq!(
            read_private_key_file(&priv_ok).unwrap().len(),
            MAX_PEM_BYTES
        );
        assert!(matches!(
            read_private_key_file(&priv_over),
            Err(SignError::FileTooLarge)
        ));
        assert!(matches!(
            read_private_key_file(&priv_bad_utf8),
            Err(SignError::InvalidUtf8)
        ));

        let (ok_e, big_e) = ("a".repeat(MAX_PEM_BYTES), "a".repeat(MAX_PEM_BYTES + 1));
        assert!(read_private_key_with_env(KeySource::Env("K"), |_| Some(ok_e.clone())).is_ok());
        let over = read_private_key_with_env(KeySource::Env("K"), |_| Some(big_e.clone()));
        assert!(matches!(over, Err(SignError::FileTooLarge)));
        let e1 = read_private_key_with_env(KeySource::Env(""), |_| None);
        let e2 = read_private_key_with_env(KeySource::Env("K"), |_| None);
        assert!(matches!(e1, Err(SignError::MissingEnvVar)));
        assert!(matches!(e2, Err(SignError::MissingEnvVar)));

        let d1 = decode_private_key_pem(SLH, &ml.private_pem);
        let d2 = decode_private_key_pem(ML, &slh.private_pem);
        let d3 = decode_private_key_pem(ML, &ml.public_pem);
        assert!(matches!(d1, Err(SignError::InvalidKeyFormat(_))));
        assert!(matches!(d2, Err(SignError::InvalidKeyFormat(_))));
        assert!(matches!(d3, Err(SignError::InvalidKeyFormat(_))));
        sv(
            load_public_key_pem(SLH, &ml.public_pem),
            VerifyError::InvalidPublicKey,
        );

        let now = resolve_now(Some(NOW)).unwrap();
        inv(resolve_expires(now, Some(NOW), 1));
        inv(resolve_expires(now, None, 0));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn public_key_pem_normalization_and_precheck_output_paths() {
        let d = tmp("norm-precheck");
        let (ml, slh) = (
            generate_keypair(ML).unwrap(),
            generate_keypair(SLH).unwrap(),
        );
        for (scheme, kp) in [(ML, &ml), (SLH, &slh)] {
            let variants = [
                kp.public_pem.trim_end_matches('\n').to_owned(),
                kp.public_pem.replace('\n', "\r\n"),
                kp.public_pem.replace('\n', "\r"),
                format!("Vault note before BEGIN\n{}", kp.public_pem),
            ];
            for variant in variants {
                let loaded = load_public_key_pem(scheme, &variant).unwrap();
                assert_eq!(loaded.public_pem, kp.public_pem);
                assert_eq!(loaded.keyid, kp.keyid);
            }
            let wrong_label = kp.public_pem.replace("PUBLIC KEY", "CERTIFICATE");
            sv(
                load_public_key_pem(scheme, &wrong_label),
                VerifyError::InvalidPublicKey,
            );
        }

        let exact = d.join("exact.txt");
        write_file_secure(&exact, b"abcd", FileMode::Public0644, false).unwrap();
        inv(precheck_output_path(Path::new(""), false));
        inv(precheck_output_path(Path::new("/"), false));
        inv(precheck_output_path(&d, true));
        assert!(matches!(
            precheck_output_path(&exact, false),
            Err(SignError::Io {
                kind: io::ErrorKind::AlreadyExists,
                ..
            })
        ));
        assert!(precheck_output_path(&exact, true).is_ok());
        assert!(matches!(
            precheck_output_path(&d.join("missing-parent/out.json"), false),
            Err(SignError::Io {
                kind: io::ErrorKind::NotFound,
                ..
            })
        ));
        assert!(matches!(
            precheck_output_path(&exact.join("child.json"), false),
            Err(SignError::Io { .. })
        ));
        assert!(precheck_output_path(Path::new("nonexistent-bare-file.tmp"), false).is_ok());
        #[cfg(unix)]
        {
            let link = d.join("link.priv");
            symlink(&exact, &link).unwrap();
            assert!(matches!(
                precheck_output_path(&link, true),
                Err(SignError::SymlinkNotAllowed)
            ));
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn cli_keygen_and_colliding_output_paths() {
        let d = tmp("collide");
        let same_k = d.join("collide.key");
        inv(run_from_args_with_env(
            [
                "keepasswm-release-sign",
                "keygen",
                "--scheme",
                "ml-dsa-87",
                "--private-out",
                same_k.to_str().unwrap(),
                "--public-out",
                same_k.to_str().unwrap(),
            ],
            &|_| None,
        ));
        assert!(!same_k.exists());

        let same_f = d.join("collide.json");
        inv(run_from_args_with_env(
            [
                "keepasswm-release-sign",
                "sign-freshness",
                "--root",
                same_f.to_str().unwrap(),
                "--targets",
                same_f.to_str().unwrap(),
                "--snapshot-version",
                "1",
                "--timestamp-version",
                "1",
                "--snapshot-out",
                same_f.to_str().unwrap(),
                "--timestamp-out",
                same_f.to_str().unwrap(),
            ],
            &|_| None,
        ));
        assert!(!same_f.exists());

        let (bpriv, bpub) = (d.join("b.priv"), d.join("b.pub"));
        let args = [
            "keepasswm-release-sign",
            "keygen",
            "--scheme",
            "ml-dsa-87",
            "--private-out",
            bpriv.to_str().unwrap(),
            "--public-out",
            bpub.to_str().unwrap(),
        ];
        assert!(run_from_args_with_env(args, &|_| None).is_ok());
        assert!(run_from_args_with_env(args, &|_| None).is_err());
        let mut forced = args.to_vec();
        forced.push("--force");
        assert!(run_from_args_with_env(forced, &|_| None).is_ok());
        inv(run_from_args_with_env(
            ["keepasswm-release-sign", "sign-root"],
            &|_| None,
        ));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn keygen_leaves_no_orphaned_private_key_on_public_write_failure() {
        let d = tmp("keygen-orphan");
        let (orphan_priv, existing_pub) = (d.join("orphan.priv"), d.join("existing.pub"));
        fs::write(&existing_pub, b"keep-me").unwrap();
        let err = run_from_args_with_env(
            [
                "keepasswm-release-sign",
                "keygen",
                "--scheme",
                "ml-dsa-87",
                "--private-out",
                orphan_priv.to_str().unwrap(),
                "--public-out",
                existing_pub.to_str().unwrap(),
            ],
            &|_| None,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            SignError::Io {
                kind: io::ErrorKind::AlreadyExists,
                ..
            }
        ));
        assert!(!orphan_priv.exists());
        assert_eq!(fs::read(&existing_pub).unwrap(), b"keep-me");

        assert!(
            run_from_args_with_env(
                [
                    "keepasswm-release-sign",
                    "keygen",
                    "--scheme",
                    "ml-dsa-87",
                    "--private-out",
                    orphan_priv.to_str().unwrap(),
                    "--public-out",
                    d.join("no-dir/out.pub").to_str().unwrap(),
                    "--force",
                ],
                &|_| None,
            )
            .is_err()
        );
        assert!(!orphan_priv.exists());

        #[cfg(unix)]
        {
            let ro_dir = d.join("readonly");
            fs::create_dir_all(&ro_dir).unwrap();
            fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();
            let ro_pub = ro_dir.join("out.pub");
            let cleanup_priv = d.join("cleanup.priv");
            assert!(
                run_from_args_with_env(
                    [
                        "keepasswm-release-sign",
                        "keygen",
                        "--scheme",
                        "ml-dsa-87",
                        "--private-out",
                        cleanup_priv.to_str().unwrap(),
                        "--public-out",
                        ro_pub.to_str().unwrap(),
                    ],
                    &|_| None,
                )
                .is_err()
            );
            assert!(!cleanup_priv.exists());

            assert!(
                run_from_args_with_env(
                    [
                        "keepasswm-release-sign",
                        "keygen",
                        "--scheme",
                        "ml-dsa-87",
                        "--private-out",
                        cleanup_priv.to_str().unwrap(),
                        "--public-out",
                        ro_pub.to_str().unwrap(),
                        "--force",
                    ],
                    &|_| None,
                )
                .is_err()
            );
            assert!(cleanup_priv.exists());
            fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn root_rejects_aliased_role_keys_across_pem_variants() {
        let mk = || {
            let (m, s) = (
                generate_keypair(ML).unwrap(),
                generate_keypair(SLH).unwrap(),
            );
            let pk = RolePublicKeys {
                mldsa: load_public_key_pem(ML, &m.public_pem).unwrap(),
                slhdsa: load_public_key_pem(SLH, &s.public_pem).unwrap(),
            };
            let sk = decode_private_key_pem(ML, &m.private_pem).unwrap();
            (pk, sk)
        };
        let ((rp, rm), (tp, _), (sp, _), (tsp, _)) = (mk(), mk(), mk(), mk());
        let (now, v1) = (resolve_now(Some(NOW)).unwrap(), TufVersion::new(1).unwrap());

        for variant_pem in [
            tp.mldsa.public_pem.trim_end_matches('\n').to_owned(),
            tp.mldsa.public_pem.replace('\n', "\r\n"),
            tp.mldsa.public_pem.replace('\n', "\r"),
            format!("Preamble line\n{}", tp.mldsa.public_pem),
        ] {
            let aliased_sp = RolePublicKeys {
                mldsa: load_public_key_pem(ML, &variant_pem).unwrap(),
                slhdsa: sp.slhdsa.clone(),
            };
            let aliased_roles = [
                ("root", rp.clone()),
                ("targets", tp.clone()),
                ("snapshot", aliased_sp),
                ("timestamp", tsp.clone()),
            ];
            inv(build_and_sign_root(
                v1,
                now,
                EXP,
                None,
                &aliased_roles,
                &[&rm],
            ));
        }
    }

    #[test]
    fn tuf_schema_validation_fast_checks() {
        let mk = || {
            let (m, s) = (
                generate_keypair(ML).unwrap(),
                generate_keypair(SLH).unwrap(),
            );
            let pk = RolePublicKeys {
                mldsa: load_public_key_pem(ML, &m.public_pem).unwrap(),
                slhdsa: load_public_key_pem(SLH, &s.public_pem).unwrap(),
            };
            let sk = decode_private_key_pem(ML, &m.private_pem).unwrap();
            (pk, sk)
        };
        let ((rp, rm), (tp, tm), (sp, _), (tsp, _)) = (mk(), mk(), mk(), mk());
        let (now, v1, v2) = (
            resolve_now(Some(NOW)).unwrap(),
            TufVersion::new(1).unwrap(),
            TufVersion::new(2).unwrap(),
        );
        // L2: RolePublicKeys with wrong scheme in either slot MUST fail with InvalidKeyFormat.
        for bad_pair in [
            RolePublicKeys {
                mldsa: tp.slhdsa.clone(),
                slhdsa: rp.slhdsa.clone(),
            },
            RolePublicKeys {
                mldsa: rp.mldsa.clone(),
                slhdsa: tp.mldsa.clone(),
            },
        ] {
            let bad_roles = [
                ("root", bad_pair),
                ("targets", tp.clone()),
                ("snapshot", sp.clone()),
                ("timestamp", tsp.clone()),
            ];
            assert!(matches!(
                build_and_sign_root(v1, now, EXP, None, &bad_roles, &[&rm]),
                Err(SignError::InvalidKeyFormat(_))
            ));
        }

        let dup = [
            ("root", rp.clone()),
            ("targets", rp.clone()),
            ("snapshot", sp.clone()),
            ("timestamp", tsp.clone()),
        ];
        inv(build_and_sign_root(v1, now, EXP, None, &dup, &[&rm]));
        let ok_r = [
            ("root", rp),
            ("targets", tp),
            ("snapshot", sp),
            ("timestamp", tsp),
        ];
        inv(build_and_sign_root(v2, now, EXP, None, &ok_r, &[&rm]));

        let mut spec = TargetSpec {
            channel: Channel::Stable,
            target_path: "stable/keepasswm-desktop/2.8.0-wm.12/app.AppImage".to_owned(),
            repo: "keepasswm-desktop".to_owned(),
            platform: "linux-x86_64".to_owned(),
            artifact_kind: "appimage".to_owned(),
            app_version: "2.8.0-wm.12".to_owned(),
            monotonic_build: MonotonicBuild::new(42).unwrap(),
            min_updater_version: None,
            android_package_id: None,
            android_version_code: None,
            artifact_length: 4,
            artifact_sha256: Sha256Hex::digest_bytes(b"test"),
        };
        let st = |ex, sp: &TargetSpec, ks| build_and_sign_targets("{}", ex, v1, now, EXP, sp, ks);
        let ex_t = r#"{"signed":{"targets":{"stable/keepasswm-desktop/1.0.0/a.bin":{"custom":{"channel":"stable"}}}}}"#;

        let mut bad = spec.clone();
        bad.target_path = "preview/keepasswm-desktop/1.0.0/app.bin".to_owned();
        sv(st(None, &bad, [&tm, &rm]), VerifyError::ChannelMismatch);
        bad.channel = Channel::Preview;
        sv(
            st(Some(ex_t), &bad, [&tm, &rm]),
            VerifyError::InvalidMetadataEnvelope,
        );
        bad.channel = Channel::Stable;
        bad.target_path = "stable/keepasswm-desktop/../app.bin".to_owned();
        sv(st(None, &bad, [&tm, &rm]), VerifyError::InvalidTargetPath);

        spec.platform.clear();
        inv(st(None, &spec, [&tm, &rm]));
        spec.platform = "linux-x86_64".to_owned();
        spec.android_package_id = Some(String::new());
        spec.android_version_code = Some(1);
        inv(st(None, &spec, [&tm, &rm]));
        spec.android_package_id = Some("io.github.wmdanor.keepasswm".to_owned());
        spec.android_version_code = Some(0);
        inv(st(None, &spec, [&tm, &rm]));
        spec.android_version_code = None;
        inv(st(None, &spec, [&tm, &rm]));
        spec.android_package_id = None;
        inv(st(None, &spec, [&tm, &tm]));
    }
}

use std::collections::BTreeSet;

use keepasswm_core_release_verify::{
    Channel, KeyId, KeyScheme, ML_DSA_87_PUBLIC_KEY_LEN, ML_DSA_87_SIGNATURE_LEN, MonotonicBuild,
    OID_ML_DSA_87, OID_SLH_DSA_SHAKE_256S, PqFamily, SIGNING_SPEC_VERSION,
    SLH_DSA_SHAKE_256S_PUBLIC_KEY_LEN, SLH_DSA_SHAKE_256S_SIGNATURE_LEN, Sha256Hex,
    TAP21_PREFIX_V1, TargetPath, TufVersion, UnixSeconds, VerifyError,
    build_tap21_v1_presign_message, parse_tuf_utc_timestamp, verify_artifact_bytes,
    verify_artifact_digest,
};

#[test]
fn constants_and_oids_match_specification() {
    assert_eq!(SIGNING_SPEC_VERSION, 1);
    assert_eq!(TAP21_PREFIX_V1, [0x74, 0x75, 0x66, 0x01]);
    assert_eq!(OID_ML_DSA_87.to_string(), "2.16.840.1.101.3.4.3.19");
    assert_eq!(
        OID_SLH_DSA_SHAKE_256S.to_string(),
        "2.16.840.1.101.3.4.3.30"
    );
    assert_eq!(ML_DSA_87_PUBLIC_KEY_LEN, 2_592);
    assert_eq!(ML_DSA_87_SIGNATURE_LEN, 4_627);
    assert_eq!(SLH_DSA_SHAKE_256S_PUBLIC_KEY_LEN, 64);
    assert_eq!(SLH_DSA_SHAKE_256S_SIGNATURE_LEN, 29_792);
    assert_eq!(KeyScheme::MlDsa87V1.family(), PqFamily::Lattice);
    assert_eq!(
        KeyScheme::KpwmSlhDsaShake256sV1.family(),
        PqFamily::HashBased
    );
}

#[test]
fn all_verify_errors_have_unique_snake_case_strings_matching_display() {
    let all = [
        VerifyError::OversizedMetadata,
        VerifyError::InvalidUtf8,
        VerifyError::BomNotAllowed,
        VerifyError::MalformedJson,
        VerifyError::DuplicateJsonKey,
        VerifyError::FloatNotAllowed,
        VerifyError::InvalidMetadataEnvelope,
        VerifyError::UnsupportedSpecVersion,
        VerifyError::MetadataTypeMismatch,
        VerifyError::InvalidTimestampFormat,
        VerifyError::InvalidVersionNumber,
        VerifyError::ConsistentSnapshotRequired,
        VerifyError::InvalidKeyId,
        VerifyError::KeyIdMismatch,
        VerifyError::InvalidPublicKey,
        VerifyError::UnsupportedKeyScheme,
        VerifyError::DuplicateSignatureKeyId,
        VerifyError::InvalidSignatureFormat,
        VerifyError::InsufficientRoleThreshold,
        VerifyError::DualFamilyRequired,
        VerifyError::TooManyRootRotations,
        VerifyError::RootVersionGap,
        VerifyError::RootExpired,
        VerifyError::TimestampRollback,
        VerifyError::TimestampExpired,
        VerifyError::SnapshotRollback,
        VerifyError::SnapshotExpired,
        VerifyError::SnapshotMetaMissing,
        VerifyError::SnapshotLengthMismatch,
        VerifyError::SnapshotDigestMismatch,
        VerifyError::TargetsRollback,
        VerifyError::TargetsExpired,
        VerifyError::TargetsMetaMissing,
        VerifyError::TargetsLengthMismatch,
        VerifyError::TargetsDigestMismatch,
        VerifyError::DelegationsNotAllowed,
        VerifyError::InvalidTargetPath,
        VerifyError::TargetNotFound,
        VerifyError::ChannelMismatch,
        VerifyError::TargetMetadataMismatch,
        VerifyError::InvalidSemver,
        VerifyError::VersionDowngrade,
        VerifyError::VersionInconsistency,
        VerifyError::InvalidDigest,
        VerifyError::ArtifactLengthMismatch,
        VerifyError::ArtifactDigestMismatch,
        VerifyError::InvalidInput,
    ];
    let mut seen = BTreeSet::new();
    for err in all {
        let code = err.as_str();
        assert_eq!(err.to_string(), code);
        let meta_err = keepasswm_core_release_verify::VerifyMetadataError {
            error: err,
            next_state: None,
        };
        assert_eq!(meta_err.to_string(), code);
        assert!(seen.insert(code), "duplicate error code: {code}");
    }
}

#[test]
fn sha256_and_keyid_enforce_exact_lowercase_hex_and_constant_time_eq() {
    let digest = Sha256Hex::digest_bytes(b"keepasswm");
    let hex = digest.to_hex_string();
    assert_eq!(hex.len(), 64);
    let parsed = Sha256Hex::parse(&hex).unwrap();
    assert!(digest.ct_eq(&parsed));
    assert!(!digest.ct_eq(&Sha256Hex::digest_bytes(b"other")));

    let kid = KeyId::parse(&hex).unwrap();
    assert!(kid.as_sha256().ct_eq(&digest));

    // Reject uppercase, short, long, non-hex
    let upper = hex.to_ascii_uppercase();
    assert_eq!(Sha256Hex::parse(&upper), Err(VerifyError::InvalidDigest));
    assert_eq!(KeyId::parse(&upper), Err(VerifyError::InvalidKeyId));
    assert_eq!(
        Sha256Hex::parse(&hex[..62]),
        Err(VerifyError::InvalidDigest)
    );
    assert_eq!(
        Sha256Hex::parse(&format!("{hex}00")),
        Err(VerifyError::InvalidDigest)
    );
    assert_eq!(
        Sha256Hex::parse(&"z".repeat(64)),
        Err(VerifyError::InvalidDigest)
    );
}

#[test]
fn channel_tuf_version_monotonic_build_and_unix_seconds_boundaries() {
    assert_eq!(Channel::parse("stable"), Ok(Channel::Stable));
    assert_eq!(Channel::parse("preview"), Ok(Channel::Preview));
    assert_eq!(Channel::Stable.as_str(), "stable");
    assert_eq!(Channel::Preview.as_str(), "preview");
    assert_eq!(Channel::parse("STABLE"), Err(VerifyError::ChannelMismatch));
    assert_eq!(Channel::parse("nightly"), Err(VerifyError::ChannelMismatch));

    assert_eq!(TufVersion::new(0), Err(VerifyError::InvalidVersionNumber));
    let v1 = TufVersion::new(1).unwrap();
    assert_eq!(v1.get(), 1);
    assert_eq!(v1.checked_next().unwrap().get(), 2);
    assert_eq!(
        TufVersion::new(u64::MAX).unwrap().checked_next(),
        Err(VerifyError::InvalidVersionNumber)
    );

    assert_eq!(MonotonicBuild::new(0), Err(VerifyError::InvalidInput));
    assert_eq!(MonotonicBuild::new(42).unwrap().get(), 42);

    assert_eq!(UnixSeconds::new(1_800_000_000).get(), 1_800_000_000);
}

#[test]
fn tuf_utc_timestamp_enforces_strict_iso8601_utc_format() {
    assert_eq!(
        parse_tuf_utc_timestamp("1970-01-01T00:00:00Z"),
        Ok(UnixSeconds::new(0))
    );
    assert_eq!(
        parse_tuf_utc_timestamp("2027-01-01T00:00:00Z"),
        Ok(UnixSeconds::new(1_798_761_600))
    );
    assert_eq!(
        parse_tuf_utc_timestamp("2047-01-01T00:00:00Z"),
        Ok(UnixSeconds::new(2_429_913_600))
    );

    for bad in [
        "",
        "2027-01-01t00:00:00Z",
        "2027-01-01T00:00:00z",
        "2027-01-01 00:00:00Z",
        "2027-01-01T00:00:00+00:00",
        "2027-01-01T00:00:00.0Z",
        "2027-02-29T00:00:00Z",
        "2027-13-01T00:00:00Z",
        "2027-01-32T00:00:00Z",
        "2027-01-01T25:00:00Z",
    ] {
        assert_eq!(
            parse_tuf_utc_timestamp(bad),
            Err(VerifyError::InvalidTimestampFormat),
            "expected rejection for {bad}"
        );
    }
}

#[test]
fn tap21_v1_presign_message_matches_exact_68_byte_framing() {
    let msg = build_tap21_v1_presign_message(b"{}");
    assert_eq!(&msg[..4], b"tuf\x01");
    // SHA-512("{}") = 27c74670adb75075fad058d5ceaf7b20c4e7786c83bae8a32f626f9782af34c9a33c2046ef60fd2a7878d378e29fec851806bbd9a67878f3a9f1cda4830763fd
    let expected_sha512 = "27c74670adb75075fad058d5ceaf7b20c4e7786c83bae8a32f626f9782af34c9a33c2046ef60fd2a7878d378e29fec851806bbd9a67878f3a9f1cda4830763fd";
    assert_eq!(base16ct::lower::encode_string(&msg[4..]), expected_sha512);
}

#[test]
fn target_path_validation_enforces_strict_posix_and_channel_rules() {
    let valid = TargetPath::parse_for_client(
        "stable/keepasswm-desktop/2.8.0-wm.12/KeePassWM-2.8.0-wm.12+x86_64.AppImage",
        Channel::Stable,
        "keepasswm-desktop",
    )
    .unwrap();
    assert_eq!(
        valid.as_str(),
        "stable/keepasswm-desktop/2.8.0-wm.12/KeePassWM-2.8.0-wm.12+x86_64.AppImage"
    );

    // Channel mismatch & repo mismatch
    assert_eq!(
        TargetPath::parse_for_client(
            "preview/keepasswm-desktop/pr-42/app.AppImage",
            Channel::Stable,
            "keepasswm-desktop"
        ),
        Err(VerifyError::ChannelMismatch)
    );
    assert_eq!(
        TargetPath::parse_for_client(
            "stable/keepasswm-android/1.17-wm.1/app.apk",
            Channel::Stable,
            "keepasswm-desktop"
        ),
        Err(VerifyError::TargetMetadataMismatch)
    );

    // Structural rejections + exact MAX_TARGET_PATH_BYTES boundary
    let prefix = "stable/keepasswm-desktop/1.0.0/";
    let exact_max_path = format!("{prefix}{}", "a".repeat(512 - prefix.len()));
    assert_eq!(exact_max_path.len(), 512);
    assert_eq!(
        TargetPath::parse_for_client(&exact_max_path, Channel::Stable, "keepasswm-desktop")
            .unwrap()
            .as_str(),
        exact_max_path
    );
    let long_path = format!("{prefix}{}", "a".repeat(513 - prefix.len()));
    for bad in [
        "",
        "/stable/keepasswm-desktop/1.0.0/app",
        "stable/keepasswm-desktop/1.0.0/app/",
        "stable/keepasswm-desktop//1.0.0/app",
        "stable/keepasswm-desktop/./app",
        "stable/keepasswm-desktop/../app",
        "stable/keepasswm-desktop/1.0.0/..",
        "stable/keepasswm-desktop/1.0.0/a\\b",
        "stable/keepasswm-desktop/1.0.0/a:b",
        "stable/keepasswm-desktop/1.0.0/a\0b",
        "stable/keepasswm-desktop/1.0.0/a\x01b",
        "stable/keepasswm-desktop/1.0.0/a\x7fb",
        "stable/keepasswm-desktop/1.0.0/a b",
        "stable/keepasswm-desktop/app",
        "stable/keepasswm-desktop/1.0.0/extra/app",
        "stable/keepasswm-desktop/1/2/3/a.bin",
        long_path.as_str(),
    ] {
        assert_eq!(
            TargetPath::parse_for_client(bad, Channel::Stable, "keepasswm-desktop"),
            Err(VerifyError::InvalidTargetPath),
            "expected InvalidTargetPath for {bad:?}"
        );
    }
}

#[test]
fn artifact_verification_checks_length_and_constant_time_sha256() {
    let payload = b"KeePassWM signed artifact bytes";
    let expected_sha = Sha256Hex::digest_bytes(payload);
    let expected_len = u64::try_from(payload.len()).unwrap();

    assert_eq!(
        verify_artifact_bytes(expected_len, &expected_sha, payload),
        Ok(())
    );
    assert_eq!(
        verify_artifact_digest(expected_len, &expected_sha, expected_len, &expected_sha),
        Ok(())
    );
    assert_eq!(
        verify_artifact_bytes(expected_len + 1, &expected_sha, payload),
        Err(VerifyError::ArtifactLengthMismatch)
    );
    assert_eq!(
        verify_artifact_bytes(expected_len - 1, &expected_sha, payload),
        Err(VerifyError::ArtifactLengthMismatch)
    );
    let wrong_sha = Sha256Hex::digest_bytes(b"tampered artifact bytes");
    assert_eq!(
        verify_artifact_digest(expected_len, &expected_sha, expected_len, &wrong_sha),
        Err(VerifyError::ArtifactDigestMismatch)
    );
}

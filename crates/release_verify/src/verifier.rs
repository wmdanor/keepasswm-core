use std::cmp::Ordering;

use crate::crypto::verify_role_signatures;
use crate::error::VerifyError;
use crate::metadata::{
    ParsedRoot, ParsedSnapshot, ParsedTargets, ParsedTimestamp, parse_root_metadata,
    parse_snapshot_metadata, parse_target_custom, parse_targets_metadata, parse_timestamp_metadata,
};
use crate::types::{
    Channel, ChannelState, MAX_ROOT_ROTATIONS, MAX_SNAPSHOT_BYTES, MAX_TARGETS_BYTES, Sha256Hex,
    TargetPath, TufVersion, UnixSeconds, VerifiedRootChain, VerifiedTarget, VerifyMetadataError,
    VerifyMetadataInput, VerifyMetadataOutput, VerifyRootChainInput, VerifyStatus,
};

struct ChannelStateTracker {
    genesis_sha256: Sha256Hex,
    root: ParsedRoot,
    root_raw: String,
    ts_raw: Option<String>,
    snap_raw: Option<String>,
    targets_raw: Option<String>,
    persisted: Option<ChannelState>,
}

impl ChannelStateTracker {
    fn snapshot(&self) -> ChannelState {
        ChannelState {
            genesis_sha256: self.genesis_sha256,
            root_json: self.root_raw.clone(),
            timestamp_json: self.ts_raw.clone(),
            snapshot_json: self.snap_raw.clone(),
            targets_json: self.targets_raw.clone(),
        }
    }

    fn record_persist_point(&mut self) {
        self.persisted = Some(self.snapshot());
    }

    fn fail(&self, error: VerifyError) -> VerifyMetadataError {
        VerifyMetadataError {
            error,
            next_state: self.persisted.clone().map(Box::new),
        }
    }
}

const fn fail_without_state(error: VerifyError) -> VerifyMetadataError {
    VerifyMetadataError {
        error,
        next_state: None,
    }
}

/// Execute the full deterministic TUF v1.0.37 + Dual-Family PQ verification pipeline
/// (`rules/release-signing.md` Section 4.2, Steps 1–6).
///
/// Pure and I/O-free: caller supplies `now_utc`, embedded root anchor, optional cached per-channel
/// state, and fetched metadata payloads. Callers MUST atomically persist `output.next_state`
/// strictly before downloading, verifying, or installing any artifact—and on error, MUST
/// atomically persist `err.next_state` whenever it is `Some(...)` so verified root revocations and
/// anti-rollback metadata version floors are never lost.
///
/// # Errors
/// Fails closed with [`VerifyMetadataError`] carrying the exact [`VerifyError`] variant and the
/// latest verified `next_state` from the last completed TUF persist point, if any.
pub fn verify_metadata(
    input: &VerifyMetadataInput,
) -> Result<VerifyMetadataOutput, VerifyMetadataError> {
    // Step 1: Load and verify embedded Root anchor, validate genesis binding, and establish K.
    let embedded_root =
        parse_and_self_verify_root(&input.embedded_root_json).map_err(fail_without_state)?;
    verify_genesis_if_v1(
        &embedded_root,
        &input.embedded_root_json,
        &input.embedded_genesis_sha256,
    )
    .map_err(fail_without_state)?;

    let mut state = bootstrap_root_state(input, embedded_root).map_err(fail_without_state)?;

    // Step 2: Process sequential Root rotations K+1 .. N with atomic operational cache clearing.
    if input.fetched_root_updates.len() > MAX_ROOT_ROTATIONS {
        return Err(state.fail(VerifyError::TooManyRootRotations));
    }
    for next_root_raw in &input.fetched_root_updates {
        let expected_version = state
            .root
            .version
            .checked_next()
            .map_err(|e| state.fail(e))?;
        let next_root = parse_root_metadata(next_root_raw).map_err(|e| state.fail(e))?;
        if next_root.version != expected_version {
            return Err(state.fail(VerifyError::RootVersionGap));
        }
        verify_role_signatures(
            &next_root.canonical_signed,
            &next_root.signatures,
            &state.root.root_role,
            &state.root.keys,
        )
        .map_err(|e| state.fail(e))?;
        verify_role_signatures(
            &next_root.canonical_signed,
            &next_root.signatures,
            &next_root.root_role,
            &next_root.keys,
        )
        .map_err(|e| state.fail(e))?;
        invalidate_caches_on_root_change(
            &state.root,
            &next_root,
            &mut state.ts_raw,
            &mut state.snap_raw,
            &mut state.targets_raw,
        );
        state.root = next_root;
        state.root_raw.clone_from(next_root_raw);
        state.record_persist_point();
    }

    // Unconditional final Root expiry check (executes even when N == K with zero rotations).
    if state.root.expires <= input.now_utc {
        return Err(state.fail(VerifyError::RootExpired));
    }

    // Step 3: Verify & persist Timestamp (equal-version retention + unconditional expiry check).
    let (active_ts, new_ts_raw, trusted_cached_snap) = verify_timestamp_step(
        &state.root,
        &input.fetched_timestamp_json,
        state.ts_raw.as_deref(),
        state.snap_raw.as_deref(),
        input.now_utc,
    )
    .map_err(|e| state.fail(e))?;
    if let Some(raw) = new_ts_raw {
        state.ts_raw = Some(raw);
        state.record_persist_point();
    }

    // Step 4: Verify & persist Snapshot (expiry-checked cache reuse or fetched + fast-forward floor).
    let (active_snap, new_snap_raw) = verify_snapshot_step(
        &state.root,
        &active_ts,
        trusted_cached_snap,
        state.snap_raw.as_deref(),
        input.fetched_snapshot_json.as_deref(),
        input.now_utc,
    )
    .map_err(|e| state.fail(e))?;
    if let Some(raw) = new_snap_raw {
        state.snap_raw = Some(raw);
        state.record_persist_point();
    }

    // Step 5: Verify & persist Targets (expiry-checked cache reuse or fetched; reject v1 delegations).
    let (active_targets, new_targets_raw) = verify_targets_step(
        &state.root,
        &active_snap,
        state.targets_raw.as_deref(),
        input.fetched_targets_json.as_deref(),
        input.now_utc,
    )
    .map_err(|e| state.fail(e))?;
    if let Some(raw) = new_targets_raw {
        state.targets_raw = Some(raw);
        state.record_persist_point();
    }

    // Step 6: Validate target path, channel, platform, Android fields, version floor, and updater version.
    let status = verify_target_selection_step(input, &active_targets).map_err(|e| state.fail(e))?;

    Ok(VerifyMetadataOutput {
        status,
        next_state: state.snapshot(),
        root_version: state.root.version,
        timestamp_version: active_ts.version,
        snapshot_version: active_snap.version,
        targets_version: active_targets.version,
    })
}

/// Verify a complete Root rotation chain (`1.root.json -> 2.root.json -> ... -> N.root.json`).
///
/// Intended for build-time / CI validation of an embedded newest Root against the channel's
/// pinned genesis `1.root.json` digest.
///
/// # Errors
/// Fails closed if `1.root.json` does not match `expected_genesis_sha256`, any chain step fails
/// dual-family old+new root verification or version continuity, or `root(N)` is expired.
pub fn verify_root_chain(input: &VerifyRootChainInput) -> Result<VerifiedRootChain, VerifyError> {
    if input.root_updates.len() > MAX_ROOT_ROTATIONS {
        return Err(VerifyError::TooManyRootRotations);
    }

    let genesis = parse_and_self_verify_root(&input.genesis_root_json)?;
    if genesis.version != TufVersion::new(1)? {
        return Err(VerifyError::RootVersionGap);
    }
    let computed_genesis = Sha256Hex::digest_bytes(input.genesis_root_json.as_bytes());
    if !computed_genesis.ct_eq(&input.expected_genesis_sha256) {
        return Err(VerifyError::InvalidInput);
    }

    let mut current = genesis;
    for next_raw in &input.root_updates {
        let expected_ver = current.version.checked_next()?;
        let next = parse_root_metadata(next_raw)?;
        if next.version != expected_ver {
            return Err(VerifyError::RootVersionGap);
        }
        verify_role_signatures(
            &next.canonical_signed,
            &next.signatures,
            &current.root_role,
            &current.keys,
        )?;
        verify_role_signatures(
            &next.canonical_signed,
            &next.signatures,
            &next.root_role,
            &next.keys,
        )?;
        current = next;
    }

    if current.expires <= input.now_utc {
        return Err(VerifyError::RootExpired);
    }

    Ok(VerifiedRootChain {
        genesis_sha256: input.expected_genesis_sha256,
        final_version: current.version,
        final_expires_utc: current.expires,
    })
}

/// Verify a single sequential Root rotation step (`prev_root(N) -> next_root(N+1)`) and enforce
/// that `next_root` is unexpired at `now_utc`.
///
/// # Errors
/// Fails closed on any schema, version-gap, dual-family old+new Root signature, or expiry violation.
pub fn verify_root_transition(
    prev_root_json: &str,
    next_root_json: &str,
    now_utc: crate::types::UnixSeconds,
) -> Result<TufVersion, VerifyError> {
    let prev = parse_and_self_verify_root(prev_root_json)?;
    let expected_ver = prev.version.checked_next()?;
    let next = parse_root_metadata(next_root_json)?;
    if next.version != expected_ver {
        return Err(VerifyError::RootVersionGap);
    }
    verify_role_signatures(
        &next.canonical_signed,
        &next.signatures,
        &prev.root_role,
        &prev.keys,
    )?;
    verify_role_signatures(
        &next.canonical_signed,
        &next.signatures,
        &next.root_role,
        &next.keys,
    )?;
    if next.expires <= now_utc {
        return Err(VerifyError::RootExpired);
    }
    Ok(next.version)
}

/// Verify a signed `targets.json` against a trusted `root.json` at `now_utc` without requiring
/// `snapshot.json` or `timestamp.json` (used by role-separated `targets` signing jobs before
/// the downstream freshness job runs).
///
/// Enforces dual-family PQ signatures, non-expiry of both `root` and `targets`, absence of
/// v1 `delegations`, non-empty `targets` map, single-channel consistency, valid `SemVer` on
/// `version` and `min_updater_version`, and strict §3.3 custom metadata, target path,
/// and paired Android fields on every target entry.
///
/// # Errors
/// Fails closed on any Root, signature, expiry, schema, `SemVer`, channel, or target-path violation.
pub fn verify_targets_standalone(
    root_json: &str,
    targets_json: &str,
    now_utc: UnixSeconds,
) -> Result<TufVersion, VerifyError> {
    let (version, _) = verify_targets_inner(root_json, targets_json, Some(now_utc))?;
    Ok(version)
}

/// Cryptographically verify a signed `targets.json` against a trusted `root.json` without
/// checking metadata expiry (used when validating an existing `targets.json` before merging
/// and refreshing it).
///
/// Enforces `root.json` self-verification, strict `targets.json` parsing (bounded size,
/// strict JSON, no `delegations`), dual-family PQ signatures under `root.targets_role`,
/// non-empty `targets` map, single-channel consistency, valid `SemVer` on `version` and
/// `min_updater_version`, and strict §3.3 custom metadata, target path, and paired Android
/// fields on every target entry.
///
/// # Errors
/// Fails closed on any Root, signature, schema, `SemVer`, channel, or target-path violation.
pub fn verify_targets_against_root_ignoring_expiry(
    root_json: &str,
    targets_json: &str,
) -> Result<(TufVersion, Channel), VerifyError> {
    verify_targets_inner(root_json, targets_json, None)
}

fn verify_targets_inner(
    root_json: &str,
    targets_json: &str,
    now_utc: Option<UnixSeconds>,
) -> Result<(TufVersion, Channel), VerifyError> {
    let root = parse_and_self_verify_root(root_json)?;
    if let Some(now) = now_utc
        && root.expires <= now
    {
        return Err(VerifyError::RootExpired);
    }
    let targets = parse_targets_metadata(targets_json)?;
    verify_role_signatures(
        &targets.canonical_signed,
        &targets.signatures,
        &root.targets_role,
        &root.keys,
    )?;
    if let Some(now) = now_utc
        && targets.expires <= now
    {
        return Err(VerifyError::TargetsExpired);
    }
    let channel = validate_targets_entries(&targets)?;
    Ok((targets.version, channel))
}

fn validate_targets_entries(targets: &ParsedTargets) -> Result<Channel, VerifyError> {
    let mut expected_channel: Option<Channel> = None;
    for (path, entry) in &targets.targets {
        let custom = parse_target_custom(entry.custom.as_ref())?;
        if let Some(ch) = expected_channel {
            if custom.channel != ch {
                return Err(VerifyError::ChannelMismatch);
            }
        } else {
            expected_channel = Some(custom.channel);
        }
        let _ = TargetPath::parse_for_client(path, custom.channel, &custom.repo)?;
        let _ = semver::Version::parse(&custom.version).map_err(|_| VerifyError::InvalidSemver)?;
        if let Some(min_ver) = custom.min_updater_version.as_deref() {
            let _ = semver::Version::parse(min_ver).map_err(|_| VerifyError::InvalidSemver)?;
        }
        if custom.android_package_id.is_some() != custom.android_version_code.is_some() {
            return Err(VerifyError::TargetMetadataMismatch);
        }
    }
    expected_channel.ok_or(VerifyError::TargetNotFound)
}

/// Pure constant-time verification of a streamed artifact's exact byte length and SHA-256 digest
/// (`rules/release-signing.md` Section 4.2 Step 7).
///
/// # Errors
/// Returns [`VerifyError::ArtifactLengthMismatch`] or [`VerifyError::ArtifactDigestMismatch`].
pub fn verify_artifact_digest(
    expected_length: u64,
    expected_sha256: &Sha256Hex,
    actual_length: u64,
    actual_sha256: &Sha256Hex,
) -> Result<(), VerifyError> {
    if actual_length != expected_length {
        return Err(VerifyError::ArtifactLengthMismatch);
    }
    if !actual_sha256.ct_eq(expected_sha256) {
        return Err(VerifyError::ArtifactDigestMismatch);
    }
    Ok(())
}

/// Pure verification of in-memory artifact bytes against verified target length and SHA-256 digest.
///
/// # Errors
/// Returns [`VerifyError::ArtifactLengthMismatch`] or [`VerifyError::ArtifactDigestMismatch`].
pub fn verify_artifact_bytes(
    expected_length: u64,
    expected_sha256: &Sha256Hex,
    artifact_bytes: &[u8],
) -> Result<(), VerifyError> {
    let actual_length =
        u64::try_from(artifact_bytes.len()).map_err(|_| VerifyError::ArtifactLengthMismatch)?;
    let actual_sha256 = Sha256Hex::digest_bytes(artifact_bytes);
    verify_artifact_digest(
        expected_length,
        expected_sha256,
        actual_length,
        &actual_sha256,
    )
}

fn parse_and_self_verify_root(raw_json: &str) -> Result<ParsedRoot, VerifyError> {
    let root = parse_root_metadata(raw_json)?;
    verify_role_signatures(
        &root.canonical_signed,
        &root.signatures,
        &root.root_role,
        &root.keys,
    )?;
    Ok(root)
}

fn verify_genesis_if_v1(
    root: &ParsedRoot,
    raw_json: &str,
    expected_genesis_sha256: &Sha256Hex,
) -> Result<(), VerifyError> {
    if root.version.get() == 1 {
        let computed = Sha256Hex::digest_bytes(raw_json.as_bytes());
        if !computed.ct_eq(expected_genesis_sha256) {
            return Err(VerifyError::InvalidInput);
        }
    }
    Ok(())
}

fn bootstrap_root_state(
    input: &VerifyMetadataInput,
    embedded_root: ParsedRoot,
) -> Result<ChannelStateTracker, VerifyError> {
    let Some(cached) = &input.cached_state else {
        let mut tracker = ChannelStateTracker {
            genesis_sha256: input.embedded_genesis_sha256,
            root: embedded_root,
            root_raw: input.embedded_root_json.clone(),
            ts_raw: None,
            snap_raw: None,
            targets_raw: None,
            persisted: None,
        };
        tracker.record_persist_point();
        return Ok(tracker);
    };

    // Subcase C2 / genesis mismatch: wipe all cached state and bootstrap from embedded_root.
    if !cached.genesis_sha256.ct_eq(&input.embedded_genesis_sha256) {
        let mut tracker = ChannelStateTracker {
            genesis_sha256: input.embedded_genesis_sha256,
            root: embedded_root,
            root_raw: input.embedded_root_json.clone(),
            ts_raw: None,
            snap_raw: None,
            targets_raw: None,
            persisted: None,
        };
        tracker.record_persist_point();
        return Ok(tracker);
    }

    let cached_root = parse_and_self_verify_root(&cached.root_json)?;
    verify_genesis_if_v1(
        &cached_root,
        &cached.root_json,
        &input.embedded_genesis_sha256,
    )?;

    let mut ts_raw = cached.timestamp_json.clone();
    let mut snap_raw = cached.snapshot_json.clone();
    let mut targets_raw = cached.targets_json.clone();

    if embedded_root.version > cached_root.version {
        invalidate_caches_on_root_change(
            &cached_root,
            &embedded_root,
            &mut ts_raw,
            &mut snap_raw,
            &mut targets_raw,
        );
        let mut tracker = ChannelStateTracker {
            genesis_sha256: input.embedded_genesis_sha256,
            root: embedded_root,
            root_raw: input.embedded_root_json.clone(),
            ts_raw,
            snap_raw,
            targets_raw,
            persisted: None,
        };
        tracker.record_persist_point();
        Ok(tracker)
    } else {
        Ok(ChannelStateTracker {
            genesis_sha256: input.embedded_genesis_sha256,
            root: cached_root,
            root_raw: cached.root_json.clone(),
            ts_raw,
            snap_raw,
            targets_raw,
            persisted: None,
        })
    }
}

fn invalidate_caches_on_root_change(
    old_root: &ParsedRoot,
    new_root: &ParsedRoot,
    cached_ts: &mut Option<String>,
    cached_snap: &mut Option<String>,
    cached_targets: &mut Option<String>,
) {
    // TUF v1.0.37 §5.3.11: if timestamp or snapshot keyids or threshold changed,
    // atomically clear cached timestamp, snapshot, and targets metadata.
    if old_root.timestamp_role != new_root.timestamp_role
        || old_root.snapshot_role != new_root.snapshot_role
    {
        *cached_ts = None;
        *cached_snap = None;
        *cached_targets = None;
    } else if old_root.targets_role != new_root.targets_role {
        *cached_targets = None;
    }
}

fn verify_timestamp_step(
    current_root: &ParsedRoot,
    fetched_timestamp_json: &str,
    cached_ts_raw: Option<&str>,
    cached_snap_raw: Option<&str>,
    now_utc: crate::types::UnixSeconds,
) -> Result<(ParsedTimestamp, Option<String>, Option<ParsedSnapshot>), VerifyError> {
    let new_ts = parse_timestamp_metadata(fetched_timestamp_json)?;
    verify_role_signatures(
        &new_ts.canonical_signed,
        &new_ts.signatures,
        &current_root.timestamp_role,
        &current_root.keys,
    )?;

    let (active_ts, new_ts_raw) = if let Some(raw_cached_ts) = cached_ts_raw {
        let cached_ts = parse_timestamp_metadata(raw_cached_ts)?;
        verify_role_signatures(
            &cached_ts.canonical_signed,
            &cached_ts.signatures,
            &current_root.timestamp_role,
            &current_root.keys,
        )?;
        match new_ts.version.cmp(&cached_ts.version) {
            Ordering::Less => return Err(VerifyError::TimestampRollback),
            Ordering::Equal => (cached_ts, None),
            Ordering::Greater => {
                if new_ts.snapshot_meta.version < cached_ts.snapshot_meta.version {
                    return Err(VerifyError::SnapshotRollback);
                }
                (new_ts, Some(fetched_timestamp_json.to_owned()))
            }
        }
    } else {
        (new_ts, Some(fetched_timestamp_json.to_owned()))
    };

    // Unconditional freshness check (for BOTH new and retained equal-version active_timestamp).
    if active_ts.expires <= now_utc {
        return Err(VerifyError::TimestampExpired);
    }

    // If a trusted cached snapshot survived Step 1/2, verify it and check timestamp floor against it.
    let trusted_cached_snap = if let Some(raw_cached_snap) = cached_snap_raw {
        let snap = parse_snapshot_metadata(raw_cached_snap)?;
        verify_role_signatures(
            &snap.canonical_signed,
            &snap.signatures,
            &current_root.snapshot_role,
            &current_root.keys,
        )?;
        if active_ts.snapshot_meta.version < snap.version {
            return Err(VerifyError::SnapshotRollback);
        }
        Some(snap)
    } else {
        None
    };

    Ok((active_ts, new_ts_raw, trusted_cached_snap))
}

fn verify_snapshot_step(
    current_root: &ParsedRoot,
    active_ts: &ParsedTimestamp,
    trusted_cached_snap: Option<ParsedSnapshot>,
    cached_snap_raw: Option<&str>,
    fetched_snapshot_json: Option<&str>,
    now_utc: crate::types::UnixSeconds,
) -> Result<(ParsedSnapshot, Option<String>), VerifyError> {
    let expected = active_ts.snapshot_meta;

    // Expiry-checked cached snapshot reuse.
    if let (Some(cached_snap), Some(raw_cached)) = (&trusted_cached_snap, cached_snap_raw) {
        let cached_len_matches = u64::try_from(raw_cached.len()).ok() == Some(expected.length);
        let cached_hash_matches =
            Sha256Hex::digest_bytes(raw_cached.as_bytes()).ct_eq(&expected.sha256);
        if cached_snap.version == expected.version && cached_len_matches && cached_hash_matches {
            if cached_snap.expires <= now_utc {
                return Err(VerifyError::SnapshotExpired);
            }
            return Ok((cached_snap.clone(), None));
        }
    }

    let raw_fetched = fetched_snapshot_json.ok_or(VerifyError::SnapshotMetaMissing)?;
    if raw_fetched.len() > MAX_SNAPSHOT_BYTES {
        return Err(VerifyError::OversizedMetadata);
    }
    let actual_len =
        u64::try_from(raw_fetched.len()).map_err(|_| VerifyError::SnapshotLengthMismatch)?;
    if actual_len != expected.length {
        return Err(VerifyError::SnapshotLengthMismatch);
    }
    if !Sha256Hex::digest_bytes(raw_fetched.as_bytes()).ct_eq(&expected.sha256) {
        return Err(VerifyError::SnapshotDigestMismatch);
    }

    let new_snap = parse_snapshot_metadata(raw_fetched)?;
    if new_snap.version != expected.version {
        return Err(VerifyError::SnapshotRollback);
    }
    verify_role_signatures(
        &new_snap.canonical_signed,
        &new_snap.signatures,
        &current_root.snapshot_role,
        &current_root.keys,
    )?;

    // Fast-forward-safe targets rollback check strictly from cached_snapshot.meta["targets.json"].
    // (`new_snap.version == expected.version >= cached_snap.version` is already guaranteed above.)
    if let Some(cached_snap) = trusted_cached_snap
        && new_snap.targets_meta.version < cached_snap.targets_meta.version
    {
        return Err(VerifyError::TargetsRollback);
    }

    if new_snap.expires <= now_utc {
        return Err(VerifyError::SnapshotExpired);
    }

    Ok((new_snap, Some(raw_fetched.to_owned())))
}

fn verify_targets_step(
    current_root: &ParsedRoot,
    active_snap: &ParsedSnapshot,
    cached_targets_raw: Option<&str>,
    fetched_targets_json: Option<&str>,
    now_utc: crate::types::UnixSeconds,
) -> Result<(ParsedTargets, Option<String>), VerifyError> {
    let expected = active_snap.targets_meta;

    // Expiry-checked cached targets reuse when raw bytes match expected length & SHA-256.
    if let Some(raw_cached) = cached_targets_raw
        && u64::try_from(raw_cached.len()).ok() == Some(expected.length)
        && Sha256Hex::digest_bytes(raw_cached.as_bytes()).ct_eq(&expected.sha256)
    {
        let cached_targets = parse_targets_metadata(raw_cached)?;
        if cached_targets.version != expected.version {
            return Err(VerifyError::TargetsRollback);
        }
        verify_role_signatures(
            &cached_targets.canonical_signed,
            &cached_targets.signatures,
            &current_root.targets_role,
            &current_root.keys,
        )?;
        if cached_targets.expires <= now_utc {
            return Err(VerifyError::TargetsExpired);
        }
        return Ok((cached_targets, None));
    }

    let raw_fetched = fetched_targets_json.ok_or(VerifyError::TargetsMetaMissing)?;
    if raw_fetched.len() > MAX_TARGETS_BYTES {
        return Err(VerifyError::OversizedMetadata);
    }
    let actual_len =
        u64::try_from(raw_fetched.len()).map_err(|_| VerifyError::TargetsLengthMismatch)?;
    if actual_len != expected.length {
        return Err(VerifyError::TargetsLengthMismatch);
    }
    if !Sha256Hex::digest_bytes(raw_fetched.as_bytes()).ct_eq(&expected.sha256) {
        return Err(VerifyError::TargetsDigestMismatch);
    }

    let new_targets = parse_targets_metadata(raw_fetched)?;
    if new_targets.version != expected.version {
        return Err(VerifyError::TargetsRollback);
    }
    verify_role_signatures(
        &new_targets.canonical_signed,
        &new_targets.signatures,
        &current_root.targets_role,
        &current_root.keys,
    )?;
    if new_targets.expires <= now_utc {
        return Err(VerifyError::TargetsExpired);
    }

    Ok((new_targets, Some(raw_fetched.to_owned())))
}

fn verify_target_selection_step(
    input: &VerifyMetadataInput,
    active_targets: &ParsedTargets,
) -> Result<VerifyStatus, VerifyError> {
    let exp = &input.expected_target;
    if exp.repo.is_empty() || exp.platform.is_empty() || exp.artifact_kind.is_empty() {
        return Err(VerifyError::InvalidInput);
    }

    let validated_path = TargetPath::parse_for_client(&exp.target_path, input.channel, &exp.repo)?;
    let entry = active_targets
        .targets
        .get(validated_path.as_str())
        .ok_or(VerifyError::TargetNotFound)?;

    let custom = parse_target_custom(entry.custom.as_ref())?;
    if custom.channel != input.channel {
        return Err(VerifyError::ChannelMismatch);
    }
    if custom.repo != exp.repo
        || custom.platform != exp.platform
        || custom.artifact_kind != exp.artifact_kind
    {
        return Err(VerifyError::TargetMetadataMismatch);
    }

    let installed_semver =
        semver::Version::parse(&exp.installed_version).map_err(|_| VerifyError::InvalidSemver)?;
    let target_semver =
        semver::Version::parse(&custom.version).map_err(|_| VerifyError::InvalidSemver)?;
    let min_updater_semver = custom
        .min_updater_version
        .as_deref()
        .map(semver::Version::parse)
        .transpose()
        .map_err(|_| VerifyError::InvalidSemver)?;

    // Enforce strict agreement between `custom.monotonic_build` and `custom.version`
    // using SemVer 2.0.0 §10 precedence (ignoring `+build` metadata).
    let build_cmp = custom.monotonic_build.cmp(&exp.installed_monotonic_build);
    let semver_cmp = target_semver.cmp_precedence(&installed_semver);
    if build_cmp != semver_cmp {
        return Err(VerifyError::VersionInconsistency);
    }
    if semver_cmp == Ordering::Less {
        return Err(VerifyError::VersionDowngrade);
    }

    // Fail-closed Android package ID and monotonic versionCode enforcement.
    verify_android_target_fields(
        exp.android_package_id.as_deref(),
        exp.installed_android_version_code,
        custom.android_package_id.as_deref(),
        custom.android_version_code,
        semver_cmp,
    )?;

    if semver_cmp == Ordering::Equal && !exp.allow_same_version {
        return Ok(VerifyStatus::UpToDate {
            version: custom.version,
            monotonic_build: custom.monotonic_build,
        });
    }

    if let (Some(min_updater_str), Some(min_updater_ver)) =
        (&custom.min_updater_version, &min_updater_semver)
        && installed_semver.cmp_precedence(min_updater_ver) == Ordering::Less
    {
        return Ok(VerifyStatus::ManualUpdateRequired {
            min_updater_version: min_updater_str.clone(),
            target_version: custom.version,
        });
    }

    Ok(VerifyStatus::Verified(VerifiedTarget {
        target_path: validated_path.as_str().to_owned(),
        length: entry.length,
        sha256: entry.sha256,
        channel: custom.channel,
        repo: custom.repo,
        platform: custom.platform,
        artifact_kind: custom.artifact_kind,
        version: custom.version,
        monotonic_build: custom.monotonic_build,
        min_updater_version: custom.min_updater_version,
        android_package_id: custom.android_package_id,
        android_version_code: custom.android_version_code,
    }))
}

fn verify_android_target_fields(
    expected_pkg: Option<&str>,
    installed_code: Option<u64>,
    target_pkg: Option<&str>,
    target_code: Option<u64>,
    expected_order: Ordering,
) -> Result<(), VerifyError> {
    match (expected_pkg, installed_code) {
        (None, None) => {
            if target_pkg.is_some() || target_code.is_some() {
                return Err(VerifyError::TargetMetadataMismatch);
            }
            Ok(())
        }
        (Some(exp_pkg), Some(inst_code)) => {
            if exp_pkg.is_empty() || inst_code == 0 {
                return Err(VerifyError::InvalidInput);
            }
            let (Some(tgt_pkg), Some(tgt_code)) = (target_pkg, target_code) else {
                return Err(VerifyError::TargetMetadataMismatch);
            };
            if tgt_pkg != exp_pkg {
                return Err(VerifyError::TargetMetadataMismatch);
            }
            let code_cmp = tgt_code.cmp(&inst_code);
            if code_cmp != expected_order {
                return match code_cmp {
                    Ordering::Less => Err(VerifyError::VersionDowngrade),
                    Ordering::Equal | Ordering::Greater => Err(VerifyError::VersionInconsistency),
                };
            }
            Ok(())
        }
        (Some(_), None) | (None, Some(_)) => Err(VerifyError::InvalidInput),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;
    use crate::canonical_json::CanonValue;
    use crate::metadata::{ParsedTargetEntry, RoleSpec};
    use crate::types::{Channel, KeyId, MonotonicBuild, TargetExpectation, UnixSeconds};

    fn dummy_root(ts_byte: u8, snap_byte: u8, tgt_byte: u8) -> ParsedRoot {
        let mk_role = |b: u8| RoleSpec {
            keyids: BTreeSet::from([KeyId::parse(&format!("{b:02x}").repeat(32)).unwrap()]),
            threshold: 2,
        };
        ParsedRoot {
            canonical_signed: Vec::new(),
            signatures: Vec::new(),
            version: TufVersion::new(1).unwrap(),
            expires: UnixSeconds::new(2_000_000_000),
            keys: BTreeMap::new(),
            root_role: mk_role(0x01),
            timestamp_role: mk_role(ts_byte),
            snapshot_role: mk_role(snap_byte),
            targets_role: mk_role(tgt_byte),
        }
    }

    #[test]
    fn invalidate_caches_on_root_change_covers_all_four_role_combinations() {
        let base = dummy_root(0x10, 0x20, 0x30);

        let ts_changed = dummy_root(0x11, 0x20, 0x30);
        let (mut ts, mut snap, mut tgt) = (Some("t".into()), Some("s".into()), Some("g".into()));
        invalidate_caches_on_root_change(&base, &ts_changed, &mut ts, &mut snap, &mut tgt);
        assert!(ts.is_none() && snap.is_none() && tgt.is_none());

        let snap_changed = dummy_root(0x10, 0x21, 0x30);
        let (mut ts, mut snap, mut tgt) = (Some("t".into()), Some("s".into()), Some("g".into()));
        invalidate_caches_on_root_change(&base, &snap_changed, &mut ts, &mut snap, &mut tgt);
        assert!(ts.is_none() && snap.is_none() && tgt.is_none());

        let tgt_changed = dummy_root(0x10, 0x20, 0x31);
        let (mut ts, mut snap, mut tgt) = (Some("t".into()), Some("s".into()), Some("g".into()));
        invalidate_caches_on_root_change(&base, &tgt_changed, &mut ts, &mut snap, &mut tgt);
        assert!(ts.is_some() && snap.is_some() && tgt.is_none());

        let same = dummy_root(0x10, 0x20, 0x30);
        let (mut ts, mut snap, mut tgt) = (Some("t".into()), Some("s".into()), Some("g".into()));
        invalidate_caches_on_root_change(&base, &same, &mut ts, &mut snap, &mut tgt);
        assert!(ts.is_some() && snap.is_some() && tgt.is_some());
    }

    struct Step6TargetSpec<'a> {
        target_path: &'a str,
        repo: &'a str,
        platform: &'a str,
        artifact_kind: &'a str,
        target_version: &'a str,
        target_build: u64,
        min_updater_version: Option<&'a str>,
        target_android: Option<(&'a str, u64)>,
    }

    fn make_step6_fixture(
        spec: &Step6TargetSpec<'_>,
        expected_target: TargetExpectation,
    ) -> (VerifyMetadataInput, ParsedTargets) {
        let mut custom = BTreeMap::new();
        custom.insert(
            "channel".to_owned(),
            CanonValue::String("stable".to_owned()),
        );
        custom.insert("repo".to_owned(), CanonValue::String(spec.repo.to_owned()));
        custom.insert(
            "platform".to_owned(),
            CanonValue::String(spec.platform.to_owned()),
        );
        custom.insert(
            "artifact_kind".to_owned(),
            CanonValue::String(spec.artifact_kind.to_owned()),
        );
        custom.insert(
            "version".to_owned(),
            CanonValue::String(spec.target_version.to_owned()),
        );
        custom.insert(
            "monotonic_build".to_owned(),
            CanonValue::Uint(spec.target_build),
        );
        if let Some(min_up) = spec.min_updater_version {
            custom.insert(
                "min_updater_version".to_owned(),
                CanonValue::String(min_up.to_owned()),
            );
        }
        if let Some((pkg, code)) = spec.target_android {
            custom.insert(
                "android_package_id".to_owned(),
                CanonValue::String(pkg.to_owned()),
            );
            custom.insert("android_version_code".to_owned(), CanonValue::Uint(code));
        }

        let mut targets = BTreeMap::new();
        targets.insert(
            spec.target_path.to_owned(),
            ParsedTargetEntry {
                length: 1024,
                sha256: Sha256Hex::digest_bytes(b"artifact"),
                custom: Some(custom),
            },
        );
        let parsed_targets = ParsedTargets {
            canonical_signed: Vec::new(),
            signatures: Vec::new(),
            version: TufVersion::new(1).unwrap(),
            expires: UnixSeconds::new(2_000_000_000),
            targets,
        };
        let input = VerifyMetadataInput {
            now_utc: UnixSeconds::new(1_800_000_000),
            channel: Channel::Stable,
            embedded_genesis_sha256: Sha256Hex::digest_bytes(b"root"),
            embedded_root_json: String::new(),
            cached_state: None,
            fetched_root_updates: Vec::new(),
            fetched_timestamp_json: String::new(),
            fetched_snapshot_json: None,
            fetched_targets_json: None,
            expected_target,
        };
        (input, parsed_targets)
    }

    fn desktop_expectation(
        target_path: &str,
        installed_version: &str,
        installed_build: u64,
        allow_same_version: bool,
    ) -> TargetExpectation {
        TargetExpectation {
            target_path: target_path.to_owned(),
            repo: "keepasswm-desktop".to_owned(),
            platform: "linux-x86_64".to_owned(),
            artifact_kind: "appimage".to_owned(),
            installed_version: installed_version.to_owned(),
            installed_monotonic_build: MonotonicBuild::new(installed_build).unwrap(),
            allow_same_version,
            android_package_id: None,
            installed_android_version_code: None,
        }
    }

    #[test]
    fn step6_enforces_downgrade_consistency_and_android_before_manual_update_required() {
        // 1. Downgraded target with installed_version < min_updater_version MUST fail closed.
        let path = "stable/keepasswm-desktop/1.0.0/app.AppImage";
        let (input, targets) = make_step6_fixture(
            &Step6TargetSpec {
                target_path: path,
                repo: "keepasswm-desktop",
                platform: "linux-x86_64",
                artifact_kind: "appimage",
                target_version: "1.0.0",
                target_build: 10,
                min_updater_version: Some("3.0.0"),
                target_android: None,
            },
            desktop_expectation(path, "2.0.0", 20, false),
        );
        assert_eq!(
            verify_target_selection_step(&input, &targets),
            Err(VerifyError::VersionDowngrade)
        );

        // 2. Version-inconsistent target with installed_version < min_updater_version MUST fail closed.
        let path_inc = "stable/keepasswm-desktop/2.0.0/app.AppImage";
        let (input, targets) = make_step6_fixture(
            &Step6TargetSpec {
                target_path: path_inc,
                repo: "keepasswm-desktop",
                platform: "linux-x86_64",
                artifact_kind: "appimage",
                target_version: "2.0.0",
                target_build: 10,
                min_updater_version: Some("1.5.0"),
                target_android: None,
            },
            desktop_expectation(path_inc, "1.0.0", 20, false),
        );
        assert_eq!(
            verify_target_selection_step(&input, &targets),
            Err(VerifyError::VersionInconsistency)
        );

        // 3. Wrong Android package ID with installed_version < min_updater_version MUST fail closed.
        let apk_path = "stable/keepasswm-android/2.0.0/app.apk";
        let android_exp = TargetExpectation {
            target_path: apk_path.to_owned(),
            repo: "keepasswm-android".to_owned(),
            platform: "android-arm64".to_owned(),
            artifact_kind: "apk".to_owned(),
            installed_version: "1.0.0".to_owned(),
            installed_monotonic_build: MonotonicBuild::new(10).unwrap(),
            allow_same_version: false,
            android_package_id: Some("io.github.wmdanor.keepasswm".to_owned()),
            installed_android_version_code: Some(100),
        };
        let (input, targets) = make_step6_fixture(
            &Step6TargetSpec {
                target_path: apk_path,
                repo: "keepasswm-android",
                platform: "android-arm64",
                artifact_kind: "apk",
                target_version: "2.0.0",
                target_build: 20,
                min_updater_version: Some("1.5.0"),
                target_android: Some(("com.attacker.wrong", 200)),
            },
            android_exp.clone(),
        );
        assert_eq!(
            verify_target_selection_step(&input, &targets),
            Err(VerifyError::TargetMetadataMismatch)
        );

        // 4. Valid upgrade with matching Android fields and installed < min_updater_version returns ManualUpdateRequired.
        let (input, targets) = make_step6_fixture(
            &Step6TargetSpec {
                target_path: apk_path,
                repo: "keepasswm-android",
                platform: "android-arm64",
                artifact_kind: "apk",
                target_version: "2.0.0",
                target_build: 20,
                min_updater_version: Some("1.5.0"),
                target_android: Some(("io.github.wmdanor.keepasswm", 200)),
            },
            android_exp,
        );
        assert_eq!(
            verify_target_selection_step(&input, &targets),
            Ok(VerifyStatus::ManualUpdateRequired {
                min_updater_version: "1.5.0".to_owned(),
                target_version: "2.0.0".to_owned(),
            })
        );
    }

    #[test]
    fn step6_uses_semver_precedence_ignoring_build_metadata() {
        let path = "stable/keepasswm-desktop/1.0.0/app.AppImage";

        // 1.0.0+b and 1.0.0+a have equal SemVer precedence -> UpToDate when allow_same_version=false, Verified when true.
        let (mut input, targets) = make_step6_fixture(
            &Step6TargetSpec {
                target_path: path,
                repo: "keepasswm-desktop",
                platform: "linux-x86_64",
                artifact_kind: "appimage",
                target_version: "1.0.0+b",
                target_build: 10,
                min_updater_version: None,
                target_android: None,
            },
            desktop_expectation(path, "1.0.0+a", 10, false),
        );
        assert_eq!(
            verify_target_selection_step(&input, &targets),
            Ok(VerifyStatus::UpToDate {
                version: "1.0.0+b".to_owned(),
                monotonic_build: MonotonicBuild::new(10).unwrap(),
            })
        );
        input.expected_target.allow_same_version = true;
        assert!(matches!(
            verify_target_selection_step(&input, &targets),
            Ok(VerifyStatus::Verified(_))
        ));

        // 1.0.0+b with higher monotonic_build vs 1.0.0+a MUST be VersionInconsistency (equal precedence, build increased).
        let (input, targets) = make_step6_fixture(
            &Step6TargetSpec {
                target_path: path,
                repo: "keepasswm-desktop",
                platform: "linux-x86_64",
                artifact_kind: "appimage",
                target_version: "1.0.0+b",
                target_build: 11,
                min_updater_version: None,
                target_android: None,
            },
            desktop_expectation(path, "1.0.0+a", 10, false),
        );
        assert_eq!(
            verify_target_selection_step(&input, &targets),
            Err(VerifyError::VersionInconsistency)
        );

        // installed="1.0.0+a" vs min_updater_version="1.0.0+b": equal precedence MUST verify, NOT ManualUpdateRequired.
        let path_up = "stable/keepasswm-desktop/1.1.0/app.AppImage";
        let (input, targets) = make_step6_fixture(
            &Step6TargetSpec {
                target_path: path_up,
                repo: "keepasswm-desktop",
                platform: "linux-x86_64",
                artifact_kind: "appimage",
                target_version: "1.1.0+c",
                target_build: 11,
                min_updater_version: Some("1.0.0+b"),
                target_android: None,
            },
            desktop_expectation(path_up, "1.0.0+a", 10, false),
        );
        assert!(matches!(
            verify_target_selection_step(&input, &targets),
            Ok(VerifyStatus::Verified(_))
        ));
    }

    #[test]
    fn step6_rejects_omitted_android_expectations_fail_closed_and_validates_android_up_to_date() {
        // L1: Whenever target declares android_package_id OR android_version_code (either or both),
        // caller passing (None, None) MUST fail closed with TargetMetadataMismatch.
        for (tgt_pkg, tgt_code) in [
            (Some("io.github.wmdanor.keepasswm"), Some(200_u64)),
            (Some("io.github.wmdanor.keepasswm"), None),
            (None, Some(200_u64)),
        ] {
            assert_eq!(
                verify_android_target_fields(None, None, tgt_pkg, tgt_code, Ordering::Greater),
                Err(VerifyError::TargetMetadataMismatch)
            );
        }
        assert_eq!(
            verify_android_target_fields(None, None, None, None, Ordering::Greater),
            Ok(())
        );

        // Up-to-date Android target MUST still validate android_package_id and android_version_code.
        let apk_path = "stable/keepasswm-android/2.0.0/app.apk";
        let mut android_exp = TargetExpectation {
            target_path: apk_path.to_owned(),
            repo: "keepasswm-android".to_owned(),
            platform: "android-arm64".to_owned(),
            artifact_kind: "apk".to_owned(),
            installed_version: "2.0.0".to_owned(),
            installed_monotonic_build: MonotonicBuild::new(20).unwrap(),
            allow_same_version: false,
            android_package_id: Some("io.github.wmdanor.keepasswm".to_owned()),
            installed_android_version_code: Some(200),
        };
        let (input, targets) = make_step6_fixture(
            &Step6TargetSpec {
                target_path: apk_path,
                repo: "keepasswm-android",
                platform: "android-arm64",
                artifact_kind: "apk",
                target_version: "2.0.0",
                target_build: 20,
                min_updater_version: None,
                target_android: Some(("io.github.wmdanor.keepasswm", 200)),
            },
            android_exp.clone(),
        );
        assert_eq!(
            verify_target_selection_step(&input, &targets),
            Ok(VerifyStatus::UpToDate {
                version: "2.0.0".to_owned(),
                monotonic_build: MonotonicBuild::new(20).unwrap(),
            })
        );

        // Equal SemVer/build with mismatched Android package ID MUST still fail closed!
        android_exp.android_package_id = Some("io.github.wmdanor.keepasswm_nonet".to_owned());
        let (input_wrong_pkg, targets_wrong_pkg) = make_step6_fixture(
            &Step6TargetSpec {
                target_path: apk_path,
                repo: "keepasswm-android",
                platform: "android-arm64",
                artifact_kind: "apk",
                target_version: "2.0.0",
                target_build: 20,
                min_updater_version: None,
                target_android: Some(("io.github.wmdanor.keepasswm", 200)),
            },
            android_exp,
        );
        assert_eq!(
            verify_target_selection_step(&input_wrong_pkg, &targets_wrong_pkg),
            Err(VerifyError::TargetMetadataMismatch)
        );
    }

    #[test]
    fn standalone_helpers_enforce_keyid_root_transition_and_targets_invariants() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../cases/release_verify/03_tuf_pq_vectors.json");
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let fx = &doc["fixtures"];
        let root_v1 = fx["stable_root_v1"].as_str().unwrap();
        let root_v2 = fx["stable_root_v2_ops_rotated"].as_str().unwrap();
        let targets_v1 = fx["stable_targets_v1"].as_str().unwrap();
        let targets_v2 = fx["stable_targets_v2"].as_str().unwrap();
        let targets_exp = fx["stable_targets_v1_expired"].as_str().unwrap();
        let now = UnixSeconds::new(1_800_000_000);

        // compute_keyid matches root keys and rejects unknown/invalid schemes.
        let r1_json: serde_json::Value = serde_json::from_str(root_v1).unwrap();
        let (kid, kobj) = r1_json["signed"]["keys"]
            .as_object()
            .unwrap()
            .iter()
            .next()
            .unwrap();
        let computed = crate::crypto::compute_keyid(
            kobj["keytype"].as_str().unwrap(),
            kobj["scheme"].as_str().unwrap(),
            kobj["keyval"]["public"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(computed.as_sha256().to_hex_string(), *kid);
        assert_eq!(
            crate::crypto::compute_keyid("fn-dsa", "fn-dsa-1024/1", "pem"),
            Err(VerifyError::UnsupportedKeyScheme)
        );

        // verify_root_transition checks version continuity, signatures, and expiry boundary.
        assert_eq!(
            verify_root_transition(root_v1, root_v2, now),
            Ok(TufVersion::new(2).unwrap())
        );
        assert_eq!(
            verify_root_transition(root_v1, root_v1, now),
            Err(VerifyError::RootVersionGap)
        );
        assert_eq!(
            verify_root_transition(root_v1, root_v2, UnixSeconds::new(2_500_000_000)),
            Err(VerifyError::RootExpired)
        );

        // verify_targets_standalone enforces root/targets expiry and rejects fixtures containing
        // invalid SemVer targets (`bad-version.AppImage` / `bad-min-updater.AppImage`).
        assert_eq!(
            verify_targets_standalone(root_v1, targets_v2, now),
            Err(VerifyError::InvalidSemver)
        );
        assert_eq!(
            verify_targets_standalone(root_v1, targets_exp, now),
            Err(VerifyError::TargetsExpired)
        );
        let root_exp_ts = parse_root_metadata(root_v1).unwrap().expires;
        assert_eq!(
            verify_targets_standalone(root_v1, targets_v1, root_exp_ts),
            Err(VerifyError::RootExpired)
        );
        let targets_exp_ts = parse_targets_metadata(targets_v1).unwrap().expires;
        assert_eq!(
            verify_targets_standalone(root_v1, targets_v1, targets_exp_ts),
            Err(VerifyError::TargetsExpired)
        );
        assert_eq!(
            verify_targets_standalone(root_v1, targets_v1, now),
            Err(VerifyError::InvalidSemver)
        );

        // verify_targets_against_root_ignoring_expiry skips expiry (hits InvalidSemver on fixture)
        // and still rejects tampered signatures before entry validation.
        assert_eq!(
            verify_targets_against_root_ignoring_expiry(root_v1, targets_exp),
            Err(VerifyError::InvalidSemver)
        );
        let tampered = targets_v1.replace("2.8.0-wm.", "9.9.9-wm.");
        assert_eq!(
            verify_targets_against_root_ignoring_expiry(root_v1, &tampered),
            Err(VerifyError::InsufficientRoleThreshold)
        );
    }

    fn make_entry(
        ch: &str,
        repo: &str,
        ver: &str,
        min_up: Option<&str>,
        android: Option<(&str, u64)>,
    ) -> ParsedTargetEntry {
        let mut custom = BTreeMap::new();
        custom.insert("channel".to_owned(), CanonValue::String(ch.to_owned()));
        custom.insert("repo".to_owned(), CanonValue::String(repo.to_owned()));
        custom.insert(
            "platform".to_owned(),
            CanonValue::String("linux-x86_64".to_owned()),
        );
        custom.insert(
            "artifact_kind".to_owned(),
            CanonValue::String("appimage".to_owned()),
        );
        custom.insert("version".to_owned(), CanonValue::String(ver.to_owned()));
        custom.insert("monotonic_build".to_owned(), CanonValue::Uint(10));
        if let Some(m) = min_up {
            custom.insert(
                "min_updater_version".to_owned(),
                CanonValue::String(m.to_owned()),
            );
        }
        if let Some((pkg, code)) = android {
            if !pkg.is_empty() {
                custom.insert(
                    "android_package_id".to_owned(),
                    CanonValue::String(pkg.to_owned()),
                );
            }
            if code > 0 {
                custom.insert("android_version_code".to_owned(), CanonValue::Uint(code));
            }
        }
        ParsedTargetEntry {
            length: 1024,
            sha256: Sha256Hex::digest_bytes(b"artifact"),
            custom: Some(custom),
        }
    }

    fn parsed_targets_from(entries: BTreeMap<String, ParsedTargetEntry>) -> ParsedTargets {
        ParsedTargets {
            canonical_signed: Vec::new(),
            signatures: Vec::new(),
            version: TufVersion::new(1).unwrap(),
            expires: UnixSeconds::new(2_000_000_000),
            targets: entries,
        }
    }

    #[test]
    fn validate_targets_entries_enforces_semver_channel_and_android_pairing() {
        assert_eq!(
            validate_targets_entries(&parsed_targets_from(BTreeMap::new())),
            Err(VerifyError::TargetNotFound)
        );

        let mut ok_multi = BTreeMap::new();
        ok_multi.insert(
            "stable/keepasswm-desktop/2.8.0-wm.1/a.AppImage".to_owned(),
            make_entry(
                "stable",
                "keepasswm-desktop",
                "2.8.0-wm.1",
                Some("2.8.0-wm.0"),
                None,
            ),
        );
        ok_multi.insert(
            "stable/keepasswm-android/1.17.0-wm.1/a.apk".to_owned(),
            make_entry(
                "stable",
                "keepasswm-android",
                "1.17.0-wm.1",
                None,
                Some(("io.github.wmdanor.keepasswm", 100)),
            ),
        );
        assert_eq!(
            validate_targets_entries(&parsed_targets_from(ok_multi.clone())),
            Ok(Channel::Stable)
        );

        // Preview single-channel succeeds and returns Preview.
        let mut preview_only = BTreeMap::new();
        preview_only.insert(
            "preview/keepasswm-desktop/2.8.0-wm.1/a.AppImage".to_owned(),
            make_entry("preview", "keepasswm-desktop", "2.8.0-wm.1", None, None),
        );
        assert_eq!(
            validate_targets_entries(&parsed_targets_from(preview_only)),
            Ok(Channel::Preview)
        );

        // Mixed-channel multi-target MUST fail with ChannelMismatch.
        let mut mixed = ok_multi.clone();
        mixed.insert(
            "preview/keepasswm-desktop/2.8.0-wm.2/b.AppImage".to_owned(),
            make_entry("preview", "keepasswm-desktop", "2.8.0-wm.2", None, None),
        );
        assert_eq!(
            validate_targets_entries(&parsed_targets_from(mixed)),
            Err(VerifyError::ChannelMismatch)
        );

        // Invalid custom.version SemVer MUST fail with InvalidSemver.
        let mut bad_ver = BTreeMap::new();
        bad_ver.insert(
            "stable/keepasswm-desktop/not-semver/a.AppImage".to_owned(),
            make_entry("stable", "keepasswm-desktop", "not-semver", None, None),
        );
        assert_eq!(
            validate_targets_entries(&parsed_targets_from(bad_ver)),
            Err(VerifyError::InvalidSemver)
        );

        // Invalid custom.min_updater_version SemVer MUST fail with InvalidSemver.
        let mut bad_min = BTreeMap::new();
        bad_min.insert(
            "stable/keepasswm-desktop/2.8.0/a.AppImage".to_owned(),
            make_entry(
                "stable",
                "keepasswm-desktop",
                "2.8.0",
                Some("bad.ver"),
                None,
            ),
        );
        assert_eq!(
            validate_targets_entries(&parsed_targets_from(bad_min)),
            Err(VerifyError::InvalidSemver)
        );

        // Unpaired Android fields MUST fail with TargetMetadataMismatch.
        let mut half_android = BTreeMap::new();
        half_android.insert(
            "stable/keepasswm-android/1.17.0/a.apk".to_owned(),
            make_entry(
                "stable",
                "keepasswm-android",
                "1.17.0",
                None,
                Some(("io.github.wmdanor.keepasswm", 0)),
            ),
        );
        assert_eq!(
            validate_targets_entries(&parsed_targets_from(half_android)),
            Err(VerifyError::TargetMetadataMismatch)
        );
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::{Path, PathBuf};

    use keepasswm_core_merge::{
        DeletedEntry, Digest, EntryId, EntryInput, EntrySides, EntrySize, HistoryLimits,
        InputRevision, MergeChanges, MergeError, MergeInput, MergeOutput, MergedEntry,
        OutputRevision, RevisionSource, Side, SideEntry, UnixSeconds, plan_merge,
    };
    use serde::Deserialize;

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CaseRevisionWithContent {
        time: UnixSeconds,
        digest: Digest,
        size: EntrySize,
        #[serde(rename = "content")]
        _content: serde_json::Value,
    }

    impl CaseRevisionWithContent {
        const fn to_input_revision(&self) -> InputRevision {
            InputRevision {
                time: self.time,
                digest: self.digest,
                size: self.size,
            }
        }
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CaseSideEntry {
        current: CaseRevisionWithContent,
        history: Vec<CaseRevisionWithContent>,
    }

    impl CaseSideEntry {
        fn to_side_entry(&self) -> SideEntry {
            SideEntry {
                current: self.current.to_input_revision(),
                history: self
                    .history
                    .iter()
                    .map(CaseRevisionWithContent::to_input_revision)
                    .collect(),
            }
        }
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CaseEntryInput {
        id: EntryId,
        local: Option<CaseSideEntry>,
        remote: Option<CaseSideEntry>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CaseTwoDeviceInput {
        limits_local: HistoryLimits,
        limits_remote: HistoryLimits,
        entries: Vec<CaseEntryInput>,
        deleted_local: Vec<DeletedEntry>,
        deleted_remote: Vec<DeletedEntry>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CaseTwoDeviceExpected {
        effective_limits: HistoryLimits,
        entries: Vec<MergedEntry>,
        deleted: Vec<DeletedEntry>,
        local_changed: bool,
        remote_changed: bool,
        losing_edits_trimmed: u64,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct TwoDeviceCaseFile {
        id: String,
        #[serde(rename = "description")]
        _description: String,
        rules: u32,
        kind: String,
        input: CaseTwoDeviceInput,
        expected: CaseTwoDeviceExpected,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ThreeDeviceEntry {
        id: EntryId,
        current: CaseRevisionWithContent,
        history: Vec<CaseRevisionWithContent>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ThreeDeviceSnapshot {
        limits: HistoryLimits,
        entries: Vec<ThreeDeviceEntry>,
        deleted: Vec<DeletedEntry>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ThreeDeviceExpectedEntry {
        id: EntryId,
        current: InputRevision,
        history: Vec<InputRevision>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ThreeDeviceExpectedFinal {
        effective_limits: HistoryLimits,
        entries: Vec<ThreeDeviceExpectedEntry>,
        deleted: Vec<DeletedEntry>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ThreeDeviceOrder {
        name: String,
        steps: Vec<[String; 2]>,
        expected_final: ThreeDeviceExpectedFinal,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ThreeDeviceCaseFile {
        id: String,
        #[serde(rename = "description")]
        _description: String,
        rules: u32,
        kind: String,
        devices: BTreeMap<String, ThreeDeviceSnapshot>,
        orders: Vec<ThreeDeviceOrder>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct BadInputRequest {
        op: String,
        rules: u32,
        input: MergeInput,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct BadInputCaseFile {
        id: String,
        #[serde(rename = "description")]
        _description: String,
        rules: u32,
        kind: String,
        expected_status: String,
        request: BadInputRequest,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct FingerprintVector {
        id: String,
        #[serde(rename = "description")]
        _description: String,
        entry_id: EntryId,
        #[serde(rename = "content")]
        _content: serde_json::Value,
        expected_digest: Digest,
        expected_size: EntrySize,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct FingerprintsFile {
        rules: u32,
        kind: String,
        digest_spec: String,
        size_spec: String,
        vectors: Vec<FingerprintVector>,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct DeviceDb {
        limits: HistoryLimits,
        entries: BTreeMap<EntryId, SideEntry>,
        deleted: BTreeMap<EntryId, UnixSeconds>,
    }

    impl DeviceDb {
        fn from_snapshot(snap: &ThreeDeviceSnapshot) -> Self {
            let entries = snap
                .entries
                .iter()
                .map(|e| {
                    (
                        e.id,
                        SideEntry {
                            current: e.current.to_input_revision(),
                            history: e
                                .history
                                .iter()
                                .map(CaseRevisionWithContent::to_input_revision)
                                .collect(),
                        },
                    )
                })
                .collect();
            let deleted = snap.deleted.iter().map(|d| (d.id, d.time)).collect();
            Self {
                limits: snap.limits,
                entries,
                deleted,
            }
        }

        fn from_output(output: &MergeOutput) -> Self {
            let entries = output
                .entries
                .iter()
                .map(|entry| {
                    let to_rev = |r: &OutputRevision| InputRevision {
                        time: r.time,
                        digest: r.digest,
                        size: r.size,
                    };
                    (
                        entry.id,
                        SideEntry {
                            current: to_rev(&entry.current),
                            history: entry.history.iter().map(to_rev).collect(),
                        },
                    )
                })
                .collect();
            let deleted = output.deleted.iter().map(|d| (d.id, d.time)).collect();
            Self {
                limits: output.effective_limits,
                entries,
                deleted,
            }
        }

        fn from_expected_final(expected: &ThreeDeviceExpectedFinal) -> Self {
            let entries = expected
                .entries
                .iter()
                .map(|e| {
                    (
                        e.id,
                        SideEntry {
                            current: e.current,
                            history: e.history.clone(),
                        },
                    )
                })
                .collect();
            let deleted = expected.deleted.iter().map(|d| (d.id, d.time)).collect();
            Self {
                limits: expected.effective_limits,
                entries,
                deleted,
            }
        }

        fn to_merge_input(local: &Self, remote: &Self) -> MergeInput {
            let mut live_ids: BTreeSet<EntryId> = BTreeSet::new();
            live_ids.extend(local.entries.keys().copied());
            live_ids.extend(remote.entries.keys().copied());

            let entries = live_ids
                .into_iter()
                .map(|id| EntryInput {
                    id,
                    sides: EntrySides::from_options(
                        local.entries.get(&id).cloned(),
                        remote.entries.get(&id).cloned(),
                    )
                    .expect("id came from union of live entries"),
                })
                .collect();

            let deleted_local = local
                .deleted
                .iter()
                .map(|(&id, &time)| DeletedEntry { id, time })
                .collect();
            let deleted_remote = remote
                .deleted
                .iter()
                .map(|(&id, &time)| DeletedEntry { id, time })
                .collect();

            MergeInput {
                limits_local: local.limits,
                limits_remote: remote.limits,
                entries,
                deleted_local,
                deleted_remote,
            }
        }
    }

    fn cases_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("cases")
            .join("merge")
    }

    fn sorted_case_paths() -> Vec<PathBuf> {
        let mut paths: Vec<PathBuf> = fs::read_dir(cases_dir())
            .expect("cases/merge directory must exist")
            .map(|entry| entry.expect("dir entry").path())
            .filter(|path| {
                path.extension().and_then(|ext| ext.to_str()) == Some("json")
                    && path.file_name().and_then(|name| name.to_str()) != Some("fingerprints.json")
            })
            .collect();
        paths.sort();
        paths
    }

    fn swap_sides(input: &MergeInput) -> MergeInput {
        MergeInput {
            limits_local: input.limits_remote,
            limits_remote: input.limits_local,
            entries: input
                .entries
                .iter()
                .map(|entry| EntryInput {
                    id: entry.id,
                    sides: match &entry.sides {
                        EntrySides::Both { local, remote } => EntrySides::Both {
                            local: remote.clone(),
                            remote: local.clone(),
                        },
                        EntrySides::LocalOnly(local) => EntrySides::RemoteOnly(local.clone()),
                        EntrySides::RemoteOnly(remote) => EntrySides::LocalOnly(remote.clone()),
                    },
                })
                .collect(),
            deleted_local: input.deleted_remote.clone(),
            deleted_remote: input.deleted_local.clone(),
        }
    }

    fn strip_sources(entries: &[MergedEntry]) -> Vec<(EntryId, InputRevision, Vec<InputRevision>)> {
        entries
            .iter()
            .map(|entry| {
                let to_rev = |r: &OutputRevision| InputRevision {
                    time: r.time,
                    digest: r.digest,
                    size: r.size,
                };
                (
                    entry.id,
                    to_rev(&entry.current),
                    entry.history.iter().map(to_rev).collect(),
                )
            })
            .collect()
    }

    fn extract_side_db(input: &MergeInput, side: Side) -> DeviceDb {
        let (limits, deleted_slice) = match side {
            Side::Local => (input.limits_local, &input.deleted_local),
            Side::Remote => (input.limits_remote, &input.deleted_remote),
        };
        let entries = input
            .entries
            .iter()
            .filter_map(|e| {
                let s = match side {
                    Side::Local => e.sides.local(),
                    Side::Remote => e.sides.remote(),
                };
                s.map(|entry| (e.id, entry.clone()))
            })
            .collect();
        let deleted = deleted_slice.iter().map(|d| (d.id, d.time)).collect();
        DeviceDb {
            limits,
            entries,
            deleted,
        }
    }

    fn verify_source_refs(input: &MergeInput, output: &MergeOutput, case_id: &str) {
        let by_id: BTreeMap<EntryId, &EntrySides> =
            input.entries.iter().map(|e| (e.id, &e.sides)).collect();
        for entry in &output.entries {
            let sides = by_id
                .get(&entry.id)
                .unwrap_or_else(|| panic!("{case_id}: missing input entry"));
            for rev in std::iter::once(&entry.current).chain(entry.history.iter()) {
                let src_rev = match rev.source {
                    RevisionSource::Current { side: Side::Local } => sides.local().unwrap().current,
                    RevisionSource::Current { side: Side::Remote } => {
                        sides.remote().unwrap().current
                    }
                    RevisionSource::History {
                        side: Side::Local,
                        index,
                    } => sides.local().unwrap().history[index],
                    RevisionSource::History {
                        side: Side::Remote,
                        index,
                    } => sides.remote().unwrap().history[index],
                };
                assert_eq!(rev.digest, src_rev.digest, "{case_id}: source digest");
                assert_eq!(rev.size, src_rev.size, "{case_id}: source size");
                assert!(
                    rev.time <= src_rev.time,
                    "{case_id}: assigned time shifted upward"
                );
            }
        }
    }

    fn verify_symmetry_and_settling(input: &MergeInput, actual: &MergeOutput, case_id: &str) {
        let swapped_actual = plan_merge(&swap_sides(input))
            .unwrap_or_else(|err| panic!("{case_id}: swapped merge failed: {err}"));
        assert_eq!(actual.effective_limits, swapped_actual.effective_limits);
        assert_eq!(
            strip_sources(&actual.entries),
            strip_sources(&swapped_actual.entries)
        );
        assert_eq!(actual.deleted, swapped_actual.deleted);
        assert_eq!(
            actual.losing_edits_trimmed,
            swapped_actual.losing_edits_trimmed
        );
        assert_eq!(
            actual.changes.local_changed(),
            swapped_actual.changes.remote_changed()
        );
        assert_eq!(
            actual.changes.remote_changed(),
            swapped_actual.changes.local_changed()
        );

        let merged_db = DeviceDb::from_output(actual);
        for side in [Side::Local, Side::Remote] {
            let orig_db = extract_side_db(input, side);
            let resync_input = DeviceDb::to_merge_input(&merged_db, &orig_db);
            let settled = plan_merge(&resync_input)
                .unwrap_or_else(|err| panic!("{case_id}: settle {side:?} failed: {err}"));
            assert!(
                !settled.changes.local_changed(),
                "{case_id}: merged state did not settle against {side:?}"
            );
            assert_eq!(settled.effective_limits, actual.effective_limits);
            assert_eq!(
                strip_sources(&settled.entries),
                strip_sources(&actual.entries)
            );
            assert_eq!(settled.deleted, actual.deleted);
        }
    }

    fn run_two_device_case(case: &TwoDeviceCaseFile) {
        assert_eq!(case.rules, 1);
        assert_eq!(case.kind, "two_device");

        let entries = case
            .input
            .entries
            .iter()
            .map(|e| EntryInput {
                id: e.id,
                sides: EntrySides::from_options(
                    e.local.as_ref().map(CaseSideEntry::to_side_entry),
                    e.remote.as_ref().map(CaseSideEntry::to_side_entry),
                )
                .unwrap_or_else(|err| panic!("{}: invalid sides: {err}", case.id)),
            })
            .collect();

        let input = MergeInput {
            limits_local: case.input.limits_local,
            limits_remote: case.input.limits_remote,
            entries,
            deleted_local: case.input.deleted_local.clone(),
            deleted_remote: case.input.deleted_remote.clone(),
        };

        let actual =
            plan_merge(&input).unwrap_or_else(|err| panic!("{}: merge failed: {err}", case.id));

        assert_eq!(
            actual.effective_limits, case.expected.effective_limits,
            "{}: effective_limits",
            case.id
        );
        assert_eq!(
            actual.entries, case.expected.entries,
            "{}: entries",
            case.id
        );
        assert_eq!(
            actual.deleted, case.expected.deleted,
            "{}: deleted",
            case.id
        );
        assert_eq!(
            actual.changes.local_changed(),
            case.expected.local_changed,
            "{}: local_changed",
            case.id
        );
        assert_eq!(
            actual.changes.remote_changed(),
            case.expected.remote_changed,
            "{}: remote_changed",
            case.id
        );
        assert_eq!(
            actual.losing_edits_trimmed, case.expected.losing_edits_trimmed,
            "{}: losing_edits_trimmed",
            case.id
        );
        verify_source_refs(&input, &actual, &case.id);
        verify_symmetry_and_settling(&input, &actual, &case.id);
    }

    fn run_three_device_case(case: &ThreeDeviceCaseFile) {
        assert_eq!(case.rules, 1);
        assert_eq!(case.kind, "three_device");
        assert_eq!(case.devices.len(), 3);
        assert!(!case.orders.is_empty());

        for order in &case.orders {
            let mut state: BTreeMap<String, DeviceDb> = case
                .devices
                .iter()
                .map(|(name, snap)| (name.clone(), DeviceDb::from_snapshot(snap)))
                .collect();

            for [left_name, right_name] in &order.steps {
                let left = &state[left_name];
                let right = &state[right_name];
                let merge_input = DeviceDb::to_merge_input(left, right);
                let out = plan_merge(&merge_input).unwrap_or_else(|err| {
                    panic!(
                        "{} ({}): step [{left_name}, {right_name}] failed: {err}",
                        case.id, order.name
                    )
                });
                verify_source_refs(&merge_input, &out, &case.id);
                let merged = DeviceDb::from_output(&out);
                state.insert(left_name.clone(), merged.clone());
                state.insert(right_name.clone(), merged);
            }

            let expected = DeviceDb::from_expected_final(&order.expected_final);
            for (name, db) in &state {
                assert_eq!(
                    db, &expected,
                    "{} ({}): device '{name}' diverged from expected_final",
                    case.id, order.name
                );
            }

            // Verify every pair is completely settled (zero changes, zero trimmed).
            let names: Vec<String> = state.keys().cloned().collect();
            for i in 0..names.len() {
                for j in i.saturating_add(1)..names.len() {
                    let pair_input = DeviceDb::to_merge_input(&state[&names[i]], &state[&names[j]]);
                    let settled = plan_merge(&pair_input).unwrap();
                    assert_eq!(
                        settled.changes,
                        MergeChanges::Neither,
                        "{} ({}): pair ({}, {}) did not settle",
                        case.id,
                        order.name,
                        names[i],
                        names[j]
                    );
                    assert_eq!(settled.losing_edits_trimmed, 0);
                    assert_eq!(settled.effective_limits, expected.limits);
                }
            }
        }
    }

    fn run_bad_input_case(case: &BadInputCaseFile) {
        assert_eq!(case.rules, 1);
        assert_eq!(case.kind, "bad_input");
        assert_eq!(case.expected_status, "BAD_INPUT");
        assert_eq!(case.request.op, "merge.plan");
        assert_eq!(case.request.rules, 1);

        let err = plan_merge(&case.request.input)
            .expect_err(&format!("{}: expected bad input rejection", case.id));
        assert_eq!(err, MergeError::TimestampClampUnderflow, "{}", case.id);
    }

    #[test]
    fn fingerprints_fixture_schema_is_valid() {
        let path = cases_dir().join("fingerprints.json");
        let raw = fs::read_to_string(&path).expect("fingerprints.json must exist");
        let fp: FingerprintsFile = serde_json::from_str(&raw).expect("valid fingerprints schema");
        assert_eq!(fp.rules, 1);
        assert_eq!(fp.kind, "fingerprints");
        assert_eq!(fp.digest_spec, "kpwm-entry-digest-v1");
        assert_eq!(fp.size_spec, "kpwm-entry-size-v1");
        assert!(fp.vectors.len() >= 9);

        let mut seen_ids = BTreeSet::new();
        for vec in &fp.vectors {
            assert_ne!(vec.id, "");
            assert!(seen_ids.insert(vec.id.clone()));
            assert_eq!(vec.entry_id.to_hex_string().len(), 32);
            assert_eq!(vec.expected_digest.to_hex_string().len(), 64);
            assert!(vec.expected_size.get() > 0);
        }
    }

    #[test]
    fn all_shared_cases_pass_with_zero_deferred_cases() {
        let mut ran_two_device = 0_usize;
        let mut ran_three_device = 0_usize;
        let mut ran_bad_input = 0_usize;

        for path in sorted_case_paths() {
            let raw = fs::read_to_string(&path).expect("read case json");
            let probe: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
            let kind = probe["kind"].as_str().expect("case kind string");

            match kind {
                "two_device" => {
                    let case: TwoDeviceCaseFile = serde_json::from_str(&raw)
                        .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));
                    run_two_device_case(&case);
                    ran_two_device = ran_two_device.saturating_add(1);
                }
                "three_device" => {
                    let case: ThreeDeviceCaseFile = serde_json::from_str(&raw)
                        .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));
                    run_three_device_case(&case);
                    ran_three_device = ran_three_device.saturating_add(1);
                }
                "bad_input" => {
                    let case: BadInputCaseFile = serde_json::from_str(&raw)
                        .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));
                    run_bad_input_case(&case);
                    ran_bad_input = ran_bad_input.saturating_add(1);
                }
                other => panic!("unexpected case kind {other} in {}", path.display()),
            }
        }

        assert_eq!(ran_two_device, 32);
        assert_eq!(ran_three_device, 2);
        assert_eq!(ran_bad_input, 1);
    }
}

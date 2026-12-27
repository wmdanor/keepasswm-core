#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::{Path, PathBuf};

    use keepasswm_core_merge::{
        Digest, EntryId, EntryInput, EntrySides, EntrySize, HistoryLimits, InputRevision,
        LiveMergeInput, LiveMergeOutput, MergeError, MergedEntry, OutputRevision, RevisionSource,
        Side, SideEntry, UnixSeconds, plan_live_merge,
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
    struct CaseDeletedItem {
        #[serde(rename = "id")]
        _id: EntryId,
        #[serde(rename = "time")]
        _time: UnixSeconds,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CaseTwoDeviceInput {
        limits_local: HistoryLimits,
        limits_remote: HistoryLimits,
        entries: Vec<CaseEntryInput>,
        deleted_local: Vec<CaseDeletedItem>,
        deleted_remote: Vec<CaseDeletedItem>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CaseTwoDeviceExpected {
        effective_limits: HistoryLimits,
        entries: Vec<MergedEntry>,
        deleted: Vec<CaseDeletedItem>,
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
    struct BadInputEntry {
        id: EntryId,
        local: Option<SideEntry>,
        remote: Option<SideEntry>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct BadInputPayload {
        limits_local: HistoryLimits,
        limits_remote: HistoryLimits,
        entries: Vec<BadInputEntry>,
        deleted_local: Vec<CaseDeletedItem>,
        deleted_remote: Vec<CaseDeletedItem>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct BadInputRequest {
        op: String,
        rules: u32,
        input: BadInputPayload,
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

    fn swap_sides(input: &LiveMergeInput) -> LiveMergeInput {
        LiveMergeInput {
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

    fn merged_as_side_entries(output: &LiveMergeOutput) -> Vec<(EntryId, SideEntry)> {
        output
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
            .collect()
    }

    fn build_resync_input(
        merged: &LiveMergeOutput,
        original_limits: HistoryLimits,
        original_entries: &[(EntryId, Option<SideEntry>)],
    ) -> LiveMergeInput {
        let merged_map: BTreeMap<EntryId, SideEntry> =
            merged_as_side_entries(merged).into_iter().collect();
        let orig_map: BTreeMap<EntryId, Option<SideEntry>> =
            original_entries.iter().cloned().collect();

        let entries = merged_map
            .into_iter()
            .map(|(id, m_side)| {
                let remote = orig_map.get(&id).cloned().flatten();
                EntryInput {
                    id,
                    sides: EntrySides::from_options(Some(m_side), remote)
                        .expect("merged side is always present"),
                }
            })
            .collect();

        LiveMergeInput {
            limits_local: merged.effective_limits,
            limits_remote: original_limits,
            entries,
        }
    }

    fn verify_source_refs(input: &LiveMergeInput, output: &LiveMergeOutput, case_id: &str) {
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

    fn verify_symmetry_and_settling(
        input: &LiveMergeInput,
        actual: &LiveMergeOutput,
        case_id: &str,
    ) {
        let swapped_actual = plan_live_merge(&swap_sides(input))
            .unwrap_or_else(|err| panic!("{case_id}: swapped merge failed: {err}"));
        assert_eq!(actual.effective_limits, swapped_actual.effective_limits);
        assert_eq!(
            strip_sources(&actual.entries),
            strip_sources(&swapped_actual.entries)
        );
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

        let orig_local: Vec<_> = input
            .entries
            .iter()
            .map(|e| (e.id, e.sides.local().cloned()))
            .collect();
        let settled_local =
            plan_live_merge(&build_resync_input(actual, input.limits_local, &orig_local))
                .unwrap_or_else(|err| panic!("{case_id}: settle local failed: {err}"));
        assert!(!settled_local.changes.local_changed());
        assert_eq!(settled_local.effective_limits, actual.effective_limits);
        assert_eq!(
            strip_sources(&settled_local.entries),
            strip_sources(&actual.entries)
        );

        let orig_remote: Vec<_> = input
            .entries
            .iter()
            .map(|e| (e.id, e.sides.remote().cloned()))
            .collect();
        let settled_remote = plan_live_merge(&build_resync_input(
            actual,
            input.limits_remote,
            &orig_remote,
        ))
        .unwrap_or_else(|err| panic!("{case_id}: settle remote failed: {err}"));
        assert!(!settled_remote.changes.local_changed());
        assert_eq!(settled_remote.effective_limits, actual.effective_limits);
        assert_eq!(
            strip_sources(&settled_remote.entries),
            strip_sources(&actual.entries)
        );
    }

    fn run_two_device_case(case: &TwoDeviceCaseFile) {
        assert_eq!(case.rules, 1);
        assert_eq!(case.kind, "two_device");
        assert!(case.expected.deleted.is_empty());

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

        let input = LiveMergeInput {
            limits_local: case.input.limits_local,
            limits_remote: case.input.limits_remote,
            entries,
        };

        let actual = plan_live_merge(&input)
            .unwrap_or_else(|err| panic!("{}: merge failed: {err}", case.id));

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

    fn run_bad_input_case(case: BadInputCaseFile) {
        assert_eq!(case.rules, 1);
        assert_eq!(case.kind, "bad_input");
        assert_eq!(case.expected_status, "BAD_INPUT");
        assert_eq!(case.request.op, "merge.plan");
        assert_eq!(case.request.rules, 1);
        assert!(case.request.input.deleted_local.is_empty());
        assert!(case.request.input.deleted_remote.is_empty());

        let entries = case
            .request
            .input
            .entries
            .into_iter()
            .map(|e| EntryInput {
                id: e.id,
                sides: EntrySides::from_options(e.local, e.remote)
                    .expect("bad_input case has valid sides"),
            })
            .collect();

        let input = LiveMergeInput {
            limits_local: case.request.input.limits_local,
            limits_remote: case.request.input.limits_remote,
            entries,
        };

        let err = plan_live_merge(&input)
            .expect_err(&format!("{}: expected bad input rejection", case.id));
        assert_eq!(err, MergeError::TimestampClampUnderflow, "{}", case.id);
    }

    #[test]
    fn all_step6_shared_cases_match_rules_exactly() {
        let mut ran_two_device = 0_usize;
        let mut ran_bad_input = 0_usize;
        let mut skipped_step7_deletions = 0_usize;
        let mut skipped_step7_three_device = 0_usize;

        for path in sorted_case_paths() {
            let raw = fs::read_to_string(&path).expect("read case json");
            let probe: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
            let kind = probe["kind"].as_str().expect("case kind string");

            match kind {
                "two_device" => {
                    let case: TwoDeviceCaseFile = serde_json::from_str(&raw)
                        .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));
                    if !case.input.deleted_local.is_empty() || !case.input.deleted_remote.is_empty()
                    {
                        skipped_step7_deletions = skipped_step7_deletions.saturating_add(1);
                        continue;
                    }
                    run_two_device_case(&case);
                    ran_two_device = ran_two_device.saturating_add(1);
                }
                "bad_input" => {
                    let case: BadInputCaseFile = serde_json::from_str(&raw)
                        .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));
                    run_bad_input_case(case);
                    ran_bad_input = ran_bad_input.saturating_add(1);
                }
                "three_device" => {
                    skipped_step7_three_device = skipped_step7_three_device.saturating_add(1);
                }
                other => panic!("unexpected case kind {other} in {}", path.display()),
            }
        }

        assert_eq!(ran_two_device, 26);
        assert_eq!(ran_bad_input, 1);
        assert_eq!(skipped_step7_deletions, 6);
        assert_eq!(skipped_step7_three_device, 2);
    }
}

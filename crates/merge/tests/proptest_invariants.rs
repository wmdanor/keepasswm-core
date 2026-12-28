#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use keepasswm_core_merge::{
        DeletedEntry, Digest, EntryId, EntryInput, EntrySides, EntrySize, HistoryLimit,
        HistoryLimits, InputRevision, MIN_TIME, MergeChanges, MergeError, MergeInput, MergeOutput,
        MergedEntry, OutputRevision, RevisionSource, Side, SideEntry, UnixSeconds, plan_merge,
    };
    use proptest::prelude::*;

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum SlotState {
        Absent,
        Live(SideEntry),
        Deleted(UnixSeconds),
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct DeviceState {
        limits: HistoryLimits,
        entries: BTreeMap<EntryId, SideEntry>,
        deleted: BTreeMap<EntryId, UnixSeconds>,
    }

    impl DeviceState {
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

        fn canonical(&self) -> Self {
            let entries = self
                .entries
                .iter()
                .map(|(&id, side)| {
                    let mut history = side.history.clone();
                    history.sort_by_key(|r| (r.time, r.digest));
                    (
                        id,
                        SideEntry {
                            current: side.current,
                            history,
                        },
                    )
                })
                .collect();
            Self {
                limits: self.limits,
                entries,
                deleted: self.deleted.clone(),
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
                    .unwrap(),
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

    /// Deliberately non-monotonic sizes across tokens 0..6 (PR #4 L2) so high-digest items
    /// compete directly against both smaller and larger low-digest items.
    fn digest_and_size(token: u8) -> (Digest, EntrySize) {
        let mut bytes = [0_u8; 32];
        bytes[0] = token.wrapping_mul(37).wrapping_add(11);
        bytes[31] = token;
        let size = match token % 6 {
            0 => 50,
            1 => 10,
            2 => 150,
            3 => 20,
            4 => 90,
            _ => 35,
        };
        (Digest::from_bytes(bytes), EntrySize::new(size))
    }

    fn arb_time(base_time: i64, span: i64) -> impl Strategy<Value = UnixSeconds> {
        (0..=span).prop_map(move |offset| {
            let ts = base_time.checked_add(offset).unwrap();
            UnixSeconds::new(ts).unwrap()
        })
    }

    fn arb_revision(base_time: i64, span: i64) -> impl Strategy<Value = InputRevision> {
        (arb_time(base_time, span), 0_u8..6_u8).prop_map(|(time, token)| {
            let (digest, size) = digest_and_size(token);
            InputRevision { time, digest, size }
        })
    }

    fn arb_side_entry(
        base_time: i64,
        span: i64,
        max_hist: usize,
    ) -> impl Strategy<Value = SideEntry> {
        (
            arb_revision(base_time, span),
            prop::collection::vec(arb_revision(base_time, span), 0..=max_hist),
        )
            .prop_map(|(current, history)| SideEntry { current, history })
    }

    fn arb_slot_state(
        base_time: i64,
        span: i64,
        max_hist: usize,
    ) -> impl Strategy<Value = SlotState> {
        prop_oneof![
            2 => Just(SlotState::Absent),
            5 => arb_side_entry(base_time, span, max_hist).prop_map(SlotState::Live),
            3 => arb_time(base_time, span).prop_map(SlotState::Deleted),
        ]
    }

    fn arb_item_limit() -> impl Strategy<Value = HistoryLimit> {
        prop_oneof![
            Just(HistoryLimit::Finite(0)),
            Just(HistoryLimit::Finite(1)),
            Just(HistoryLimit::Finite(2)),
            Just(HistoryLimit::Finite(3)),
            Just(HistoryLimit::Finite(5)),
            Just(HistoryLimit::Unlimited),
        ]
    }

    fn arb_size_limit() -> impl Strategy<Value = HistoryLimit> {
        prop_oneof![
            Just(HistoryLimit::Finite(0)),
            Just(HistoryLimit::Finite(25)),
            Just(HistoryLimit::Finite(60)),
            Just(HistoryLimit::Finite(120)),
            Just(HistoryLimit::Finite(250)),
            Just(HistoryLimit::Unlimited),
        ]
    }

    fn arb_limits() -> impl Strategy<Value = HistoryLimits> {
        (arb_item_limit(), arb_size_limit()).prop_map(|(history_max_items, history_max_size)| {
            HistoryLimits {
                history_max_items,
                history_max_size,
            }
        })
    }

    fn slot_id(idx: usize) -> EntryId {
        let offset = u8::try_from(idx).unwrap().saturating_mul(40);
        EntryId::from_bytes([220_u8.saturating_sub(offset); 16])
    }

    fn arb_merge_input(base_time: i64, span: i64) -> impl Strategy<Value = MergeInput> {
        (
            arb_limits(),
            arb_limits(),
            prop::collection::vec(
                (
                    arb_slot_state(base_time, span, 7),
                    arb_slot_state(base_time, span, 7),
                ),
                0..=5,
            ),
        )
            .prop_map(|(limits_local, limits_remote, slots)| {
                let mut entries = Vec::new();
                let mut deleted_local = Vec::new();
                let mut deleted_remote = Vec::new();

                for (idx, (local_slot, remote_slot)) in slots.into_iter().enumerate() {
                    let id = slot_id(idx);
                    let mut local_live = None;
                    let mut remote_live = None;

                    match local_slot {
                        SlotState::Absent => {}
                        SlotState::Live(side) => local_live = Some(side),
                        SlotState::Deleted(time) => deleted_local.push(DeletedEntry { id, time }),
                    }
                    match remote_slot {
                        SlotState::Absent => {}
                        SlotState::Live(side) => remote_live = Some(side),
                        SlotState::Deleted(time) => deleted_remote.push(DeletedEntry { id, time }),
                    }

                    if let Ok(sides) = EntrySides::from_options(local_live, remote_live) {
                        entries.push(EntryInput { id, sides });
                    }
                }

                MergeInput {
                    limits_local,
                    limits_remote,
                    entries,
                    deleted_local,
                    deleted_remote,
                }
            })
    }

    fn arb_device_state(base_time: i64, span: i64) -> impl Strategy<Value = DeviceState> {
        (
            arb_limits(),
            prop::collection::vec(arb_slot_state(base_time, span, 5), 1..=3),
        )
            .prop_map(|(limits, slots)| {
                let mut entries = BTreeMap::new();
                let mut deleted = BTreeMap::new();
                for (idx, slot) in slots.into_iter().enumerate() {
                    let id = slot_id(idx);
                    match slot {
                        SlotState::Absent => {}
                        SlotState::Live(side) => {
                            entries.insert(id, side);
                        }
                        SlotState::Deleted(time) => {
                            deleted.insert(id, time);
                        }
                    }
                }
                DeviceState {
                    limits,
                    entries,
                    deleted,
                }
            })
    }

    fn arb_sync_pair() -> impl Strategy<Value = (usize, usize)> {
        prop_oneof![
            Just((0, 1)),
            Just((1, 0)),
            Just((0, 2)),
            Just((2, 0)),
            Just((1, 2)),
            Just((2, 1)),
        ]
    }

    fn swap_input(input: &MergeInput) -> MergeInput {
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

    fn extract_side_state(input: &MergeInput, side: Side) -> DeviceState {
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
        DeviceState {
            limits,
            entries,
            deleted,
        }
    }

    fn assert_entry_invariants(
        entry: &MergedEntry,
        sides: &EntrySides,
        limits: HistoryLimits,
    ) -> bool {
        let verify_rev = |rev: &OutputRevision| {
            let src = match rev.source {
                RevisionSource::Current { side: Side::Local } => sides.local().unwrap().current,
                RevisionSource::Current { side: Side::Remote } => sides.remote().unwrap().current,
                RevisionSource::History {
                    side: Side::Local,
                    index,
                } => sides.local().unwrap().history[index],
                RevisionSource::History {
                    side: Side::Remote,
                    index,
                } => sides.remote().unwrap().history[index],
            };
            assert_eq!(rev.digest, src.digest);
            assert_eq!(rev.size, src.size);
            assert!(rev.time <= src.time);
        };

        verify_rev(&entry.current);

        let mut seen_hist_digests: BTreeSet<Digest> = BTreeSet::new();
        let mut prev_time: Option<UnixSeconds> = None;
        let mut total_size: u128 = 0;
        for h in &entry.history {
            verify_rev(h);
            assert!(h.time < entry.current.time);
            if let Some(prev) = prev_time {
                assert!(h.time > prev);
            }
            assert!(seen_hist_digests.insert(h.digest));
            prev_time = Some(h.time);
            total_size = total_size.saturating_add(u128::from(h.size.get()));
        }

        if let HistoryLimit::Finite(max_items) = limits.history_max_items {
            assert!(u64::try_from(entry.history.len()).unwrap() <= max_items);
        }
        if let HistoryLimit::Finite(max_size) = limits.history_max_size {
            assert!(total_size <= u128::from(max_size));
        }

        if limits.history_max_items == HistoryLimit::Unlimited
            && limits.history_max_size == HistoryLimit::Unlimited
        {
            let mut all_input_digests: BTreeSet<Digest> = BTreeSet::new();
            for side_entry in [sides.local(), sides.remote()].into_iter().flatten() {
                all_input_digests.insert(side_entry.current.digest);
                for h in &side_entry.history {
                    all_input_digests.insert(h.digest);
                }
            }
            let mut out_digests = seen_hist_digests.clone();
            out_digests.insert(entry.current.digest);
            assert_eq!(out_digests, all_input_digests);
        }

        if let EntrySides::Both { local, remote } = sides
            && local.current.digest != remote.current.digest
        {
            let loser = if (local.current.time, local.current.digest)
                >= (remote.current.time, remote.current.digest)
            {
                remote.current
            } else {
                local.current
            };
            if !seen_hist_digests.contains(&loser.digest) {
                let item_cap_hit = match limits.history_max_items {
                    HistoryLimit::Unlimited => false,
                    HistoryLimit::Finite(cap) => u64::try_from(entry.history.len()).unwrap() == cap,
                };
                let size_cap_hit = match limits.history_max_size {
                    HistoryLimit::Unlimited => false,
                    HistoryLimit::Finite(cap) => {
                        total_size.saturating_add(u128::from(loser.size.get())) > u128::from(cap)
                    }
                };
                assert!(item_cap_hit || size_cap_hit);
                return true;
            }
        }
        false
    }

    fn assert_rule7_partition_and_tombstones(input: &MergeInput, output: &MergeOutput) {
        let out_entry_ids: Vec<EntryId> = output.entries.iter().map(|e| e.id).collect();
        let out_del_ids: Vec<EntryId> = output.deleted.iter().map(|d| d.id).collect();
        for pair in out_entry_ids.windows(2) {
            assert!(pair[0] < pair[1]);
        }
        for pair in out_del_ids.windows(2) {
            assert!(pair[0] < pair[1]);
        }

        let live_set: BTreeSet<EntryId> = out_entry_ids.iter().copied().collect();
        let del_map: BTreeMap<EntryId, UnixSeconds> =
            output.deleted.iter().map(|d| (d.id, d.time)).collect();
        assert!(live_set.is_disjoint(&del_map.keys().copied().collect()));

        let entries_by_id: BTreeMap<EntryId, &EntrySides> =
            input.entries.iter().map(|e| (e.id, &e.sides)).collect();
        let del_local: BTreeMap<EntryId, UnixSeconds> =
            input.deleted_local.iter().map(|d| (d.id, d.time)).collect();
        let del_remote: BTreeMap<EntryId, UnixSeconds> = input
            .deleted_remote
            .iter()
            .map(|d| (d.id, d.time))
            .collect();

        let mut all_input_ids: BTreeSet<EntryId> = BTreeSet::new();
        all_input_ids.extend(entries_by_id.keys().copied());
        all_input_ids.extend(del_local.keys().copied());
        all_input_ids.extend(del_remote.keys().copied());

        let mut all_output_ids = live_set.clone();
        all_output_ids.extend(del_map.keys().copied());
        assert_eq!(all_output_ids, all_input_ids);

        for id in all_input_ids {
            match (
                entries_by_id.get(&id).copied(),
                del_local.get(&id).copied(),
                del_remote.get(&id).copied(),
            ) {
                (Some(EntrySides::LocalOnly(live)), None, Some(del_t))
                | (Some(EntrySides::RemoteOnly(live)), Some(del_t), None) => {
                    if live.current.time < del_t {
                        assert_eq!(del_map.get(&id).copied(), Some(del_t));
                    } else {
                        assert!(live_set.contains(&id));
                    }
                }
                (
                    Some(
                        EntrySides::Both { .. }
                        | EntrySides::LocalOnly(_)
                        | EntrySides::RemoteOnly(_),
                    ),
                    None,
                    None,
                ) => {
                    assert!(live_set.contains(&id));
                }
                (None, Some(tl), Some(tr)) => {
                    assert_eq!(del_map.get(&id).copied(), Some(tl.max(tr)));
                }
                (None, Some(t), None) | (None, None, Some(t)) => {
                    assert_eq!(del_map.get(&id).copied(), Some(t));
                }
                other => panic!("unexpected generator state: {other:?}"),
            }
        }
    }

    fn assert_symmetry_and_settling(input: &MergeInput, output: &MergeOutput) {
        let swapped_out = plan_merge(&swap_input(input)).unwrap();
        assert_eq!(output.effective_limits, swapped_out.effective_limits);
        assert_eq!(
            strip_sources(&output.entries),
            strip_sources(&swapped_out.entries)
        );
        assert_eq!(output.deleted, swapped_out.deleted);
        assert_eq!(
            output.losing_edits_trimmed,
            swapped_out.losing_edits_trimmed
        );
        assert_eq!(
            output.changes.local_changed(),
            swapped_out.changes.remote_changed()
        );
        assert_eq!(
            output.changes.remote_changed(),
            swapped_out.changes.local_changed()
        );

        let merged_state = DeviceState::from_output(output);
        for side in [Side::Local, Side::Remote] {
            let orig_state = extract_side_state(input, side);
            let resync = DeviceState::to_merge_input(&merged_state, &orig_state);
            let settled = plan_merge(&resync).unwrap();
            assert!(!settled.changes.local_changed());
            assert_eq!(settled.effective_limits, output.effective_limits);
            assert_eq!(
                strip_sources(&settled.entries),
                strip_sources(&output.entries)
            );
            assert_eq!(settled.deleted, output.deleted);
        }

        let self_input = DeviceState::to_merge_input(&merged_state, &merged_state);
        let self_out = plan_merge(&self_input).unwrap();
        assert_eq!(self_out.changes, MergeChanges::Neither);
        assert_eq!(self_out.losing_edits_trimmed, 0);
        assert_eq!(self_out.deleted, output.deleted);
    }

    fn assert_all_invariants(input: &MergeInput, output: &MergeOutput) {
        let repeat = plan_merge(input).unwrap();
        assert_eq!(*output, repeat);

        assert_rule7_partition_and_tombstones(input, output);

        let input_by_id: BTreeMap<EntryId, &EntrySides> =
            input.entries.iter().map(|e| (e.id, &e.sides)).collect();

        let mut expected_trimmed: u64 = 0;
        for entry in &output.entries {
            if assert_entry_invariants(entry, input_by_id[&entry.id], output.effective_limits) {
                expected_trimmed = expected_trimmed.saturating_add(1);
            }
        }
        assert_eq!(output.losing_edits_trimmed, expected_trimmed);

        assert_symmetry_and_settling(input, output);
    }

    /// Returns `true` iff the rules require `TimestampClampUnderflow` for `input` (PR #4 L3).
    fn input_requires_clamp_underflow(input: &MergeInput) -> bool {
        let effective = HistoryLimits::resolve_effective(input.limits_local, input.limits_remote);
        if effective.history_max_items.is_zero() {
            return false;
        }
        let del_local: BTreeMap<EntryId, UnixSeconds> =
            input.deleted_local.iter().map(|d| (d.id, d.time)).collect();
        let del_remote: BTreeMap<EntryId, UnixSeconds> = input
            .deleted_remote
            .iter()
            .map(|d| (d.id, d.time))
            .collect();

        let min_ts = UnixSeconds::new(MIN_TIME).unwrap();
        for entry in &input.entries {
            let deleted = match &entry.sides {
                EntrySides::Both { .. } => false,
                EntrySides::LocalOnly(live) => del_remote
                    .get(&entry.id)
                    .is_some_and(|&dt| live.current.time < dt),
                EntrySides::RemoteOnly(live) => del_local
                    .get(&entry.id)
                    .is_some_and(|&dt| live.current.time < dt),
            };
            if deleted {
                continue;
            }
            let (winner_time, has_distinct_loser) = match &entry.sides {
                EntrySides::Both { local, remote } => {
                    let wt = local.current.time.max(remote.current.time);
                    (wt, local.current.digest != remote.current.digest)
                }
                EntrySides::LocalOnly(live) | EntrySides::RemoteOnly(live) => {
                    (live.current.time, false)
                }
            };
            if winner_time != min_ts {
                continue;
            }
            let has_history_candidate = [entry.sides.local(), entry.sides.remote()]
                .into_iter()
                .flatten()
                .any(|s| !s.history.is_empty());
            if has_history_candidate || has_distinct_loser {
                return true;
            }
        }
        false
    }

    proptest! {
        #[test]
        fn random_colliding_merges_with_deletions_satisfy_all_invariants(
            input in arb_merge_input(1_766_700_000, 6)
        ) {
            let output = plan_merge(&input).unwrap();
            assert_all_invariants(&input, &output);
        }

        #[test]
        fn near_min_time_merges_never_panic_and_respect_bounds(
            input in arb_merge_input(MIN_TIME, 4)
        ) {
            let requires_clamp = input_requires_clamp_underflow(&input);
            let effective = HistoryLimits::resolve_effective(input.limits_local, input.limits_remote);
            match plan_merge(&input) {
                Ok(output) => {
                    assert!(
                        !requires_clamp,
                        "expected TimestampClampUnderflow near MIN_TIME"
                    );
                    assert_all_invariants(&input, &output);
                }
                Err(MergeError::TimestampClampUnderflow) => {
                    assert!(
                        requires_clamp,
                        "unexpected TimestampClampUnderflow when no candidate clamps below MIN_TIME"
                    );
                    assert_eq!(
                        plan_merge(&swap_input(&input)),
                        Err(MergeError::TimestampClampUnderflow)
                    );
                }
                Err(MergeError::HistorySlotsExhausted) => {
                    assert!(
                        !matches!(
                            effective.history_max_items,
                            HistoryLimit::Finite(0 | 1)
                        ),
                        "HistorySlotsExhausted cannot occur when history_max_items <= 1"
                    );
                    assert_eq!(
                        plan_merge(&swap_input(&input)),
                        Err(MergeError::HistorySlotsExhausted)
                    );
                }
                Err(other) => panic!("unexpected error near MIN_TIME: {other:?}"),
            }
        }

        #[test]
        fn three_devices_converge_and_settle_across_arbitrary_sync_orders(
            d0 in arb_device_state(1_766_700_000, 6),
            d1 in arb_device_state(1_766_700_000, 6),
            d2 in arb_device_state(1_766_700_000, 6),
            prefix_schedule in prop::collection::vec(arb_sync_pair(), 1..=6),
            pull_only_schedule in prop::collection::vec(arb_sync_pair(), 1..=6),
        ) {
            // 1. Symmetric pairwise sync (both devices adopt the merged result, as in cases 31 & 32).
            let mut symmetric = [d0.clone(), d1.clone(), d2.clone()];
            for &(i, j) in &prefix_schedule {
                let out = plan_merge(&DeviceState::to_merge_input(&symmetric[i], &symmetric[j]))
                    .unwrap();
                let merged = DeviceState::from_output(&out);
                symmetric[i] = merged.clone();
                symmetric[j] = merged;
            }
            let mut converged = false;
            for _round in 0..4 {
                let mut any_changed = false;
                for (i, j) in [(0, 1), (1, 2), (0, 2)] {
                    let out = plan_merge(&DeviceState::to_merge_input(
                        &symmetric[i],
                        &symmetric[j],
                    ))
                    .unwrap();
                    let limits_changed = symmetric[i].limits != out.effective_limits
                        || symmetric[j].limits != out.effective_limits;
                    if out.changes != MergeChanges::Neither || limits_changed {
                        any_changed = true;
                        let merged = DeviceState::from_output(&out);
                        symmetric[i] = merged.clone();
                        symmetric[j] = merged;
                    }
                }
                if !any_changed
                    && symmetric[0].canonical() == symmetric[1].canonical()
                    && symmetric[1].canonical() == symmetric[2].canonical()
                {
                    converged = true;
                    break;
                }
            }
            assert!(converged, "symmetric 3-device sync did not converge within 4 rounds");
            assert_eq!(symmetric[0].canonical(), symmetric[1].canonical());
            assert_eq!(symmetric[1].canonical(), symmetric[2].canonical());
            for (i, j) in [(0, 1), (1, 2), (0, 2)] {
                let check = plan_merge(&DeviceState::to_merge_input(
                    &symmetric[i],
                    &symmetric[j],
                ))
                .unwrap();
                assert_eq!(check.changes, MergeChanges::Neither);
                assert_eq!(check.losing_edits_trimmed, 0);
                assert_eq!(check.effective_limits, symmetric[0].limits);
            }

            // 2. Asymmetric pull-only sync (only the pulling device updates, modeling delayed upload).
            let mut pull_only = [d0, d1, d2];
            for &(i, j) in &pull_only_schedule {
                let out =
                    plan_merge(&DeviceState::to_merge_input(&pull_only[i], &pull_only[j])).unwrap();
                pull_only[i] = DeviceState::from_output(&out);
            }
            let mut pull_converged = false;
            for _round in 0..5 {
                let mut any_changed = false;
                for (i, j) in [(0, 1), (1, 2), (2, 0)] {
                    let out = plan_merge(&DeviceState::to_merge_input(
                        &pull_only[i],
                        &pull_only[j],
                    ))
                    .unwrap();
                    if out.changes.local_changed() || pull_only[i].limits != out.effective_limits {
                        any_changed = true;
                        pull_only[i] = DeviceState::from_output(&out);
                    }
                }
                if !any_changed
                    && pull_only[0].canonical() == pull_only[1].canonical()
                    && pull_only[1].canonical() == pull_only[2].canonical()
                {
                    pull_converged = true;
                    break;
                }
            }
            assert!(
                pull_converged,
                "asymmetric pull-only 3-device sync did not converge within 5 rounds"
            );
            assert_eq!(pull_only[0].canonical(), pull_only[1].canonical());
            assert_eq!(pull_only[1].canonical(), pull_only[2].canonical());
            for (i, j) in [(0, 1), (1, 2), (0, 2)] {
                let check = plan_merge(&DeviceState::to_merge_input(
                    &pull_only[i],
                    &pull_only[j],
                ))
                .unwrap();
                assert_eq!(check.changes, MergeChanges::Neither);
                assert_eq!(check.losing_edits_trimmed, 0);
                assert_eq!(check.effective_limits, pull_only[0].limits);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use keepasswm_core_merge::{
        Digest, EntryId, EntryInput, EntrySides, EntrySize, HistoryLimit, HistoryLimits,
        InputRevision, LiveMergeInput, LiveMergeOutput, MIN_TIME, MergeChanges, MergeError,
        MergedEntry, OutputRevision, RevisionSource, Side, SideEntry, UnixSeconds, plan_live_merge,
    };
    use proptest::prelude::*;

    fn digest_and_size(token: u8) -> (Digest, EntrySize) {
        let mut bytes = [0_u8; 32];
        bytes[0] = token.wrapping_mul(37).wrapping_add(11);
        bytes[31] = token;
        let size = match token % 6 {
            0 => 10,
            1 => 20,
            2 => 35,
            3 => 50,
            4 => 90,
            _ => 150,
        };
        (Digest::from_bytes(bytes), EntrySize::new(size))
    }

    fn arb_revision(base_time: i64, span: i64) -> impl Strategy<Value = InputRevision> {
        (0..=span, 0_u8..6_u8).prop_map(move |(offset, token)| {
            let (digest, size) = digest_and_size(token);
            let ts = base_time.checked_add(offset).unwrap();
            InputRevision {
                time: UnixSeconds::new(ts).unwrap(),
                digest,
                size,
            }
        })
    }

    fn arb_side_entry(base_time: i64, span: i64) -> impl Strategy<Value = SideEntry> {
        (
            arb_revision(base_time, span),
            prop::collection::vec(arb_revision(base_time, span), 0..=8),
        )
            .prop_map(|(current, history)| SideEntry { current, history })
    }

    fn arb_entry_sides(base_time: i64, span: i64) -> impl Strategy<Value = EntrySides> {
        prop_oneof![
            6 => (arb_side_entry(base_time, span), arb_side_entry(base_time, span))
                .prop_map(|(local, remote)| EntrySides::Both { local, remote }),
            1 => arb_side_entry(base_time, span).prop_map(EntrySides::LocalOnly),
            1 => arb_side_entry(base_time, span).prop_map(EntrySides::RemoteOnly),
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

    fn sides_list_id_byte(idx: usize) -> u8 {
        let offset = u8::try_from(idx).unwrap().saturating_mul(50);
        200_u8.saturating_sub(offset)
    }

    fn arb_live_input(base_time: i64, span: i64) -> impl Strategy<Value = LiveMergeInput> {
        (
            arb_limits(),
            arb_limits(),
            prop::collection::vec(arb_entry_sides(base_time, span), 0..=4),
        )
            .prop_map(|(limits_local, limits_remote, sides_list)| {
                let entries = sides_list
                    .into_iter()
                    .enumerate()
                    .map(|(idx, sides)| EntryInput {
                        id: EntryId::from_bytes([sides_list_id_byte(idx); 16]),
                        sides,
                    })
                    .collect();
                LiveMergeInput {
                    limits_local,
                    limits_remote,
                    entries,
                }
            })
    }

    fn swap_input(input: &LiveMergeInput) -> LiveMergeInput {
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

    fn merged_to_side_map(output: &LiveMergeOutput) -> BTreeMap<EntryId, SideEntry> {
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

    fn resync_with_side(
        merged: &LiveMergeOutput,
        other_limits: HistoryLimits,
        input: &LiveMergeInput,
        side: Side,
    ) -> LiveMergeInput {
        let merged_map = merged_to_side_map(merged);
        let orig_map: BTreeMap<EntryId, Option<SideEntry>> = input
            .entries
            .iter()
            .map(|e| {
                let side_entry = match side {
                    Side::Local => e.sides.local().cloned(),
                    Side::Remote => e.sides.remote().cloned(),
                };
                (e.id, side_entry)
            })
            .collect();

        let entries = merged_map
            .into_iter()
            .map(|(id, merged_side)| {
                let other = orig_map.get(&id).cloned().flatten();
                EntryInput {
                    id,
                    sides: EntrySides::from_options(Some(merged_side), other).unwrap(),
                }
            })
            .collect();

        LiveMergeInput {
            limits_local: merged.effective_limits,
            limits_remote: other_limits,
            entries,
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

    fn assert_symmetry_and_settling(input: &LiveMergeInput, output: &LiveMergeOutput) {
        let swapped_out = plan_live_merge(&swap_input(input)).unwrap();
        assert_eq!(output.effective_limits, swapped_out.effective_limits);
        assert_eq!(
            strip_sources(&output.entries),
            strip_sources(&swapped_out.entries)
        );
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

        let settled_local = plan_live_merge(&resync_with_side(
            output,
            input.limits_local,
            input,
            Side::Local,
        ))
        .unwrap();
        assert!(!settled_local.changes.local_changed());
        assert_eq!(settled_local.effective_limits, output.effective_limits);
        assert_eq!(
            strip_sources(&settled_local.entries),
            strip_sources(&output.entries)
        );

        let settled_remote = plan_live_merge(&resync_with_side(
            output,
            input.limits_remote,
            input,
            Side::Remote,
        ))
        .unwrap();
        assert!(!settled_remote.changes.local_changed());
        assert_eq!(settled_remote.effective_limits, output.effective_limits);
        assert_eq!(
            strip_sources(&settled_remote.entries),
            strip_sources(&output.entries)
        );

        let self_input = LiveMergeInput {
            limits_local: output.effective_limits,
            limits_remote: output.effective_limits,
            entries: merged_to_side_map(output)
                .into_iter()
                .map(|(id, side)| EntryInput {
                    id,
                    sides: EntrySides::Both {
                        local: side.clone(),
                        remote: side,
                    },
                })
                .collect(),
        };
        let self_out = plan_live_merge(&self_input).unwrap();
        assert_eq!(self_out.changes, MergeChanges::Neither);
        assert_eq!(self_out.losing_edits_trimmed, 0);
    }

    fn assert_all_invariants(input: &LiveMergeInput, output: &LiveMergeOutput) {
        let repeat = plan_live_merge(input).unwrap();
        assert_eq!(*output, repeat);

        let out_ids: Vec<EntryId> = output.entries.iter().map(|e| e.id).collect();
        let expected_ids: BTreeSet<EntryId> = input.entries.iter().map(|e| e.id).collect();
        assert_eq!(out_ids.len(), expected_ids.len());
        for pair in out_ids.windows(2) {
            assert!(pair[0] < pair[1]);
        }
        assert_eq!(
            out_ids.iter().copied().collect::<BTreeSet<_>>(),
            expected_ids
        );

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

    proptest! {
        #[test]
        fn random_colliding_merges_satisfy_all_rules_and_invariants(
            input in arb_live_input(1_766_700_000, 6)
        ) {
            let output = plan_live_merge(&input).unwrap();
            assert_all_invariants(&input, &output);
        }

        #[test]
        fn near_min_time_merges_never_panic_and_respect_bounds(
            input in arb_live_input(MIN_TIME, 4)
        ) {
            match plan_live_merge(&input) {
                Ok(output) => assert_all_invariants(&input, &output),
                Err(MergeError::TimestampClampUnderflow | MergeError::HistorySlotsExhausted) => {
                    let swapped = swap_input(&input);
                    assert!(matches!(
                        plan_live_merge(&swapped),
                        Err(MergeError::TimestampClampUnderflow | MergeError::HistorySlotsExhausted)
                    ));
                }
                Err(other) => panic!("unexpected error near MIN_TIME: {other:?}"),
            }
        }
    }
}

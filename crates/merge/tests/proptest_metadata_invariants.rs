#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use keepasswm_core_merge::{
        CustomDataEntryInput, CustomDataMergeInput, CustomIconInput, CustomIconsMergeInput,
        DeletedCustomData, DeletedEntry, Digest, EntryId, GroupInput, GroupsMergeInput, MAX_TIME,
        MIN_TIME, MasterKeyInput, MasterKeySelection, MergeChanges, MetadataMergeInput,
        MetadataMergeOutput, MetadataSides, ScalarFieldInput, ScalarFieldSide, SideCustomData,
        SideCustomIcon, SideGroup, UnixSeconds, VaultScalarFieldsInput, plan_metadata_merge,
    };
    use proptest::prelude::*;

    const BASE_TIME: i64 = 1_766_700_000;

    fn make_digest(byte: u8) -> Digest {
        let mut raw = [0_u8; 32];
        raw[0] = byte.wrapping_mul(53).wrapping_add(7);
        raw[31] = byte;
        Digest::from_bytes(raw)
    }

    fn make_id(byte: u8) -> EntryId {
        let mut raw = [0_u8; 16];
        raw[0] = byte;
        raw[15] = byte.wrapping_mul(17).wrapping_add(3);
        EntryId::from_bytes(raw)
    }

    fn arb_time() -> impl Strategy<Value = UnixSeconds> {
        prop_oneof![
            1 => Just(UnixSeconds::new(MIN_TIME).unwrap()),
            1 => Just(UnixSeconds::new(MAX_TIME).unwrap()),
            8 => (0_i64..=10_i64)
                .prop_map(|offset| UnixSeconds::new(BASE_TIME.checked_add(offset).unwrap()).unwrap()),
        ]
    }

    fn arb_opt_time() -> impl Strategy<Value = Option<UnixSeconds>> {
        prop_oneof![Just(None), arb_time().prop_map(Some)]
    }

    fn arb_digest() -> impl Strategy<Value = Digest> {
        (0_u8..8_u8).prop_map(make_digest)
    }

    #[derive(Debug, Clone)]
    enum OptSlot<T> {
        Absent,
        Live(T),
        Deleted(UnixSeconds),
    }

    fn arb_custom_data_slot() -> impl Strategy<Value = OptSlot<SideCustomData>> {
        prop_oneof![
            Just(OptSlot::Absent),
            (arb_opt_time(), arb_digest()).prop_map(|(time, value_digest)| OptSlot::Live(
                SideCustomData { time, value_digest }
            )),
            arb_time().prop_map(OptSlot::Deleted),
        ]
    }

    fn arb_icon_slot() -> impl Strategy<Value = OptSlot<SideCustomIcon>> {
        prop_oneof![
            Just(OptSlot::Absent),
            (arb_opt_time(), arb_digest()).prop_map(|(time, content_digest)| OptSlot::Live(
                SideCustomIcon {
                    time,
                    content_digest
                }
            )),
            arb_time().prop_map(OptSlot::Deleted),
        ]
    }

    fn arb_scalar_side() -> impl Strategy<Value = ScalarFieldSide> {
        (arb_time(), arb_digest())
            .prop_map(|(time, value_digest)| ScalarFieldSide { time, value_digest })
    }

    fn arb_scalar_pair() -> impl Strategy<Value = ScalarFieldInput> {
        (arb_scalar_side(), arb_scalar_side())
            .prop_map(|(local, remote)| ScalarFieldInput { local, remote })
    }

    #[derive(Debug, Clone)]
    struct SideGroupChoice {
        present: bool,
        del_time: Option<UnixSeconds>,
        time: UnixSeconds,
        location_changed: UnixSeconds,
        properties_digest: Digest,
        has_live_entries: bool,
        parent_choice: usize,
    }

    fn arb_side_group_choice() -> impl Strategy<Value = SideGroupChoice> {
        (
            any::<bool>(),
            prop_oneof![Just(None), arb_time().prop_map(Some)],
            arb_time(),
            arb_time(),
            arb_digest(),
            any::<bool>(),
            0_usize..16_usize,
        )
            .prop_map(
                |(
                    present,
                    del_time,
                    time,
                    location_changed,
                    properties_digest,
                    has_live_entries,
                    parent_choice,
                )| SideGroupChoice {
                    present,
                    del_time,
                    time,
                    location_changed,
                    properties_digest,
                    has_live_entries,
                    parent_choice,
                },
            )
    }

    fn build_side_forest(
        num_roots: usize,
        order_seed: &[usize],
        choices: &[SideGroupChoice],
    ) -> (BTreeMap<EntryId, SideGroup>, Vec<DeletedEntry>) {
        let mut live: BTreeMap<EntryId, SideGroup> = BTreeMap::new();
        let mut deleted: Vec<DeletedEntry> = Vec::new();
        let mut live_ids_in_order: Vec<EntryId> = Vec::new();

        // Always keep roots eligible first; non-roots only join if at least one earlier live node exists.
        for (idx, c) in choices.iter().enumerate().take(num_roots) {
            let id = make_id(u8::try_from(idx).unwrap());
            if c.present {
                live.insert(
                    id,
                    SideGroup {
                        time: c.time,
                        parent_id: None,
                        location_changed: c.location_changed,
                        properties_digest: c.properties_digest,
                        has_live_entries: c.has_live_entries,
                    },
                );
                live_ids_in_order.push(id);
            } else if let Some(time) = c.del_time {
                deleted.push(DeletedEntry { id, time });
            }
        }

        let mut non_root_indices: Vec<usize> = (num_roots..choices.len()).collect();
        non_root_indices.sort_by_key(|&idx| {
            let pos = idx.saturating_sub(num_roots);
            (order_seed.get(pos).copied().unwrap_or(0), idx)
        });

        for idx in non_root_indices {
            let id = make_id(u8::try_from(idx).unwrap());
            let c = &choices[idx];
            if c.present && !live_ids_in_order.is_empty() {
                let p_idx = c
                    .parent_choice
                    .checked_rem(live_ids_in_order.len())
                    .unwrap();
                let parent_id = live_ids_in_order[p_idx];
                live.insert(
                    id,
                    SideGroup {
                        time: c.time,
                        parent_id: Some(parent_id),
                        location_changed: c.location_changed,
                        properties_digest: c.properties_digest,
                        has_live_entries: c.has_live_entries,
                    },
                );
                live_ids_in_order.push(id);
            } else if let Some(time) = c.del_time {
                deleted.push(DeletedEntry { id, time });
            }
        }

        (live, deleted)
    }

    fn arb_groups_input() -> impl Strategy<Value = GroupsMergeInput> {
        (1_usize..=2_usize, 0_usize..=6_usize).prop_flat_map(|(num_roots, num_non_roots)| {
            let total = num_roots.checked_add(num_non_roots).unwrap();
            (
                Just(num_roots),
                prop::collection::vec(0_usize..100_usize, num_non_roots),
                prop::collection::vec(0_usize..100_usize, num_non_roots),
                prop::collection::vec(arb_side_group_choice(), total),
                prop::collection::vec(arb_side_group_choice(), total),
            )
                .prop_map(|(roots, order_l, order_r, choices_l, choices_r)| {
                    let (live_l, deleted_local) = build_side_forest(roots, &order_l, &choices_l);
                    let (live_r, deleted_remote) = build_side_forest(roots, &order_r, &choices_r);
                    let mut all_live: BTreeSet<EntryId> = BTreeSet::new();
                    all_live.extend(live_l.keys().copied());
                    all_live.extend(live_r.keys().copied());
                    let items = all_live
                        .into_iter()
                        .map(|id| GroupInput {
                            id,
                            sides: MetadataSides::from_options(
                                live_l.get(&id).copied(),
                                live_r.get(&id).copied(),
                            )
                            .unwrap(),
                        })
                        .collect();
                    GroupsMergeInput {
                        items,
                        deleted_local,
                        deleted_remote,
                    }
                })
        })
    }

    fn build_custom_data(
        slots: Vec<(OptSlot<SideCustomData>, OptSlot<SideCustomData>)>,
    ) -> CustomDataMergeInput {
        let mut entries = Vec::new();
        let mut deleted_local = Vec::new();
        let mut deleted_remote = Vec::new();
        for (idx, (l, r)) in slots.into_iter().enumerate() {
            let key_id = make_digest(u8::try_from(idx).unwrap());
            let mut l_live = None;
            let mut r_live = None;
            match l {
                OptSlot::Absent => {}
                OptSlot::Live(v) => l_live = Some(v),
                OptSlot::Deleted(time) => deleted_local.push(DeletedCustomData { key_id, time }),
            }
            match r {
                OptSlot::Absent => {}
                OptSlot::Live(v) => r_live = Some(v),
                OptSlot::Deleted(time) => deleted_remote.push(DeletedCustomData { key_id, time }),
            }
            if l_live.is_some() || r_live.is_some() {
                entries.push(CustomDataEntryInput {
                    key_id,
                    sides: MetadataSides::from_options(l_live, r_live).unwrap(),
                });
            }
        }
        CustomDataMergeInput {
            entries,
            deleted_local,
            deleted_remote,
        }
    }

    fn build_icons(
        slots: Vec<(OptSlot<SideCustomIcon>, OptSlot<SideCustomIcon>)>,
    ) -> CustomIconsMergeInput {
        let mut items = Vec::new();
        let mut deleted_local = Vec::new();
        let mut deleted_remote = Vec::new();
        for (idx, (l, r)) in slots.into_iter().enumerate() {
            let id = make_id(u8::try_from(idx).unwrap());
            let mut l_live = None;
            let mut r_live = None;
            match l {
                OptSlot::Absent => {}
                OptSlot::Live(v) => l_live = Some(v),
                OptSlot::Deleted(time) => deleted_local.push(DeletedEntry { id, time }),
            }
            match r {
                OptSlot::Absent => {}
                OptSlot::Live(v) => r_live = Some(v),
                OptSlot::Deleted(time) => deleted_remote.push(DeletedEntry { id, time }),
            }
            if l_live.is_some() || r_live.is_some() {
                items.push(CustomIconInput {
                    id,
                    sides: MetadataSides::from_options(l_live, r_live).unwrap(),
                });
            }
        }
        CustomIconsMergeInput {
            items,
            deleted_local,
            deleted_remote,
        }
    }

    fn arb_metadata_input() -> impl Strategy<Value = MetadataMergeInput> {
        (
            prop::collection::vec((arb_custom_data_slot(), arb_custom_data_slot()), 0..=6),
            prop::collection::vec((arb_icon_slot(), arb_icon_slot()), 0..=6),
            arb_groups_input(),
            (any::<bool>(), arb_time(), arb_time()),
            (
                arb_scalar_pair(),
                arb_scalar_pair(),
                arb_scalar_pair(),
                arb_scalar_pair(),
            ),
        )
            .prop_map(
                |(cd, icons, groups, (keys_differ, lk, rk), (name, desc, user, settings))| {
                    MetadataMergeInput {
                        custom_data: build_custom_data(cd),
                        custom_icons: build_icons(icons),
                        groups,
                        master_key: MasterKeyInput {
                            keys_differ,
                            local_changed: lk,
                            remote_changed: rk,
                        },
                        fields: VaultScalarFieldsInput {
                            name,
                            description: desc,
                            default_user_name: user,
                            settings,
                        },
                    }
                },
            )
    }

    fn swap_sides<T: Copy>(sides: MetadataSides<T>) -> MetadataSides<T> {
        match sides {
            MetadataSides::Both { local, remote } => MetadataSides::Both {
                local: remote,
                remote: local,
            },
            MetadataSides::LocalOnly(local) => MetadataSides::RemoteOnly(local),
            MetadataSides::RemoteOnly(remote) => MetadataSides::LocalOnly(remote),
        }
    }

    fn swap_input(input: &MetadataMergeInput) -> MetadataMergeInput {
        MetadataMergeInput {
            custom_data: CustomDataMergeInput {
                entries: input
                    .custom_data
                    .entries
                    .iter()
                    .map(|e| CustomDataEntryInput {
                        key_id: e.key_id,
                        sides: swap_sides(e.sides),
                    })
                    .collect(),
                deleted_local: input.custom_data.deleted_remote.clone(),
                deleted_remote: input.custom_data.deleted_local.clone(),
            },
            custom_icons: CustomIconsMergeInput {
                items: input
                    .custom_icons
                    .items
                    .iter()
                    .map(|i| CustomIconInput {
                        id: i.id,
                        sides: swap_sides(i.sides),
                    })
                    .collect(),
                deleted_local: input.custom_icons.deleted_remote.clone(),
                deleted_remote: input.custom_icons.deleted_local.clone(),
            },
            groups: GroupsMergeInput {
                items: input
                    .groups
                    .items
                    .iter()
                    .map(|g| GroupInput {
                        id: g.id,
                        sides: swap_sides(g.sides),
                    })
                    .collect(),
                deleted_local: input.groups.deleted_remote.clone(),
                deleted_remote: input.groups.deleted_local.clone(),
            },
            master_key: MasterKeyInput {
                keys_differ: input.master_key.keys_differ,
                local_changed: input.master_key.remote_changed,
                remote_changed: input.master_key.local_changed,
            },
            fields: VaultScalarFieldsInput {
                name: ScalarFieldInput {
                    local: input.fields.name.remote,
                    remote: input.fields.name.local,
                },
                description: ScalarFieldInput {
                    local: input.fields.description.remote,
                    remote: input.fields.description.local,
                },
                default_user_name: ScalarFieldInput {
                    local: input.fields.default_user_name.remote,
                    remote: input.fields.default_user_name.local,
                },
                settings: ScalarFieldInput {
                    local: input.fields.settings.remote,
                    remote: input.fields.settings.local,
                },
            },
        }
    }

    fn groups_as_identical_input(
        input: &GroupsMergeInput,
        output: &MetadataMergeOutput,
    ) -> GroupsMergeInput {
        let live_entries_by_group: BTreeMap<EntryId, bool> = input
            .items
            .iter()
            .map(|g| {
                let has = match g.sides {
                    MetadataSides::LocalOnly(s) | MetadataSides::RemoteOnly(s) => {
                        s.has_live_entries
                    }
                    MetadataSides::Both { local, remote } => {
                        local.has_live_entries || remote.has_live_entries
                    }
                };
                (g.id, has)
            })
            .collect();
        GroupsMergeInput {
            items: output
                .groups
                .items
                .iter()
                .map(|g| {
                    let s = SideGroup {
                        time: g.time,
                        parent_id: g.parent_id,
                        location_changed: g.location_changed,
                        properties_digest: g.properties_digest,
                        has_live_entries: live_entries_by_group
                            .get(&g.id)
                            .copied()
                            .unwrap_or(false),
                    };
                    GroupInput {
                        id: g.id,
                        sides: MetadataSides::Both {
                            local: s,
                            remote: s,
                        },
                    }
                })
                .collect(),
            deleted_local: output.groups.deleted.clone(),
            deleted_remote: output.groups.deleted.clone(),
        }
    }

    fn output_as_identical_input(
        input: &MetadataMergeInput,
        output: &MetadataMergeOutput,
    ) -> MetadataMergeInput {
        let mk_time = UnixSeconds::new(BASE_TIME).unwrap();
        let scalar = |time: UnixSeconds, value_digest: Digest| ScalarFieldInput {
            local: ScalarFieldSide { time, value_digest },
            remote: ScalarFieldSide { time, value_digest },
        };
        MetadataMergeInput {
            custom_data: CustomDataMergeInput {
                entries: output
                    .custom_data
                    .entries
                    .iter()
                    .map(|e| {
                        let s = SideCustomData {
                            time: e.time,
                            value_digest: e.value_digest,
                        };
                        CustomDataEntryInput {
                            key_id: e.key_id,
                            sides: MetadataSides::Both {
                                local: s,
                                remote: s,
                            },
                        }
                    })
                    .collect(),
                deleted_local: output.custom_data.deleted.clone(),
                deleted_remote: output.custom_data.deleted.clone(),
            },
            custom_icons: CustomIconsMergeInput {
                items: output
                    .custom_icons
                    .items
                    .iter()
                    .map(|i| {
                        let s = SideCustomIcon {
                            time: i.time,
                            content_digest: i.content_digest,
                        };
                        CustomIconInput {
                            id: i.id,
                            sides: MetadataSides::Both {
                                local: s,
                                remote: s,
                            },
                        }
                    })
                    .collect(),
                deleted_local: output.custom_icons.deleted.clone(),
                deleted_remote: output.custom_icons.deleted.clone(),
            },
            groups: groups_as_identical_input(&input.groups, output),
            master_key: MasterKeyInput {
                keys_differ: false,
                local_changed: mk_time,
                remote_changed: mk_time,
            },
            fields: VaultScalarFieldsInput {
                name: scalar(output.fields.name.time, output.fields.name.value_digest),
                description: scalar(
                    output.fields.description.time,
                    output.fields.description.value_digest,
                ),
                default_user_name: scalar(
                    output.fields.default_user_name.time,
                    output.fields.default_user_name.value_digest,
                ),
                settings: scalar(
                    output.fields.settings.time,
                    output.fields.settings.value_digest,
                ),
            },
        }
    }

    fn strip_cd(out: &MetadataMergeOutput) -> Vec<(Digest, Option<UnixSeconds>, Digest)> {
        out.custom_data
            .entries
            .iter()
            .map(|e| (e.key_id, e.time, e.value_digest))
            .collect()
    }

    fn strip_icons(out: &MetadataMergeOutput) -> Vec<(EntryId, Option<UnixSeconds>, Digest)> {
        out.custom_icons
            .items
            .iter()
            .map(|i| (i.id, i.time, i.content_digest))
            .collect()
    }

    fn strip_groups(
        out: &MetadataMergeOutput,
    ) -> Vec<(EntryId, UnixSeconds, Option<EntryId>, UnixSeconds, Digest)> {
        out.groups
            .items
            .iter()
            .map(|g| {
                (
                    g.id,
                    g.time,
                    g.parent_id,
                    g.location_changed,
                    g.properties_digest,
                )
            })
            .collect()
    }

    proptest! {
        #[test]
        fn metadata_merge_is_commutative_except_equal_master_key_tie(input in arb_metadata_input()) {
            let ab = plan_metadata_merge(&input).unwrap();
            let ba = plan_metadata_merge(&swap_input(&input)).unwrap();

            prop_assert_eq!(strip_cd(&ab), strip_cd(&ba));
            prop_assert_eq!(&ab.custom_data.deleted, &ba.custom_data.deleted);
            prop_assert_eq!(ab.custom_data.changes.local_changed(), ba.custom_data.changes.remote_changed());
            prop_assert_eq!(ab.custom_data.changes.remote_changed(), ba.custom_data.changes.local_changed());

            prop_assert_eq!(strip_icons(&ab), strip_icons(&ba));
            prop_assert_eq!(&ab.custom_icons.deleted, &ba.custom_icons.deleted);
            prop_assert_eq!(ab.custom_icons.changes.local_changed(), ba.custom_icons.changes.remote_changed());
            prop_assert_eq!(ab.custom_icons.changes.remote_changed(), ba.custom_icons.changes.local_changed());

            prop_assert_eq!(strip_groups(&ab), strip_groups(&ba));
            prop_assert_eq!(&ab.groups.deleted, &ba.groups.deleted);
            prop_assert_eq!(ab.groups.changes.local_changed(), ba.groups.changes.remote_changed());
            prop_assert_eq!(ab.groups.changes.remote_changed(), ba.groups.changes.local_changed());

            for (f_ab, f_ba) in [
                (ab.fields.name, ba.fields.name),
                (ab.fields.description, ba.fields.description),
                (ab.fields.default_user_name, ba.fields.default_user_name),
                (ab.fields.settings, ba.fields.settings),
            ] {
                prop_assert_eq!(f_ab.time, f_ba.time);
                prop_assert_eq!(f_ab.value_digest, f_ba.value_digest);
                prop_assert_eq!(f_ab.changes.local_changed(), f_ba.changes.remote_changed());
                prop_assert_eq!(f_ab.changes.remote_changed(), f_ba.changes.local_changed());
            }

            let mk = input.master_key;
            if mk.keys_differ && mk.local_changed == mk.remote_changed {
                prop_assert_eq!(ab.master_key.selection, MasterKeySelection::UseRemote);
                prop_assert_eq!(ba.master_key.selection, MasterKeySelection::UseRemote);
            } else {
                let expected_swapped = match ab.master_key.selection {
                    MasterKeySelection::KeepSame => MasterKeySelection::KeepSame,
                    MasterKeySelection::UseLocal => MasterKeySelection::UseRemote,
                    MasterKeySelection::UseRemote => MasterKeySelection::UseLocal,
                };
                prop_assert_eq!(ba.master_key.selection, expected_swapped);
                prop_assert_eq!(ab.changes.local_changed(), ba.changes.remote_changed());
                prop_assert_eq!(ab.changes.remote_changed(), ba.changes.local_changed());
            }
        }

        #[test]
        fn merged_output_is_idempotent_and_identical_inputs_settle(input in arb_metadata_input()) {
            let merged = plan_metadata_merge(&input).unwrap();
            let settled_input = output_as_identical_input(&input, &merged);
            let settled = plan_metadata_merge(&settled_input).unwrap();

            prop_assert_eq!(settled.changes, MergeChanges::Neither);
            prop_assert_eq!(settled.custom_data.changes, MergeChanges::Neither);
            prop_assert_eq!(settled.custom_icons.changes, MergeChanges::Neither);
            prop_assert_eq!(settled.groups.changes, MergeChanges::Neither);
            prop_assert_eq!(settled.master_key.changes, MergeChanges::Neither);
            prop_assert_eq!(settled.fields.name.changes, MergeChanges::Neither);
            prop_assert_eq!(settled.fields.description.changes, MergeChanges::Neither);
            prop_assert_eq!(settled.fields.default_user_name.changes, MergeChanges::Neither);
            prop_assert_eq!(settled.fields.settings.changes, MergeChanges::Neither);
        }

        #[test]
        fn tombstone_group_forest_root_and_cascade_invariants_hold(input in arb_metadata_input()) {
            let out = plan_metadata_merge(&input).unwrap();

            // CustomData: no silent disappearance and no unauthorized resurrection.
            let mut cd_del: BTreeMap<Digest, UnixSeconds> = BTreeMap::new();
            for d in input.custom_data.deleted_local.iter().chain(&input.custom_data.deleted_remote) {
                cd_del.entry(d.key_id).and_modify(|t| *t = (*t).max(d.time)).or_insert(d.time);
            }
            let cd_live_out: BTreeSet<Digest> = out.custom_data.entries.iter().map(|e| e.key_id).collect();
            let cd_del_out: BTreeSet<Digest> = out.custom_data.deleted.iter().map(|d| d.key_id).collect();
            for entry in &input.custom_data.entries {
                if cd_del.contains_key(&entry.key_id) {
                    let del_time = cd_del[&entry.key_id];
                    let live_time = match entry.sides {
                        MetadataSides::LocalOnly(s) | MetadataSides::RemoteOnly(s) => s.time,
                        MetadataSides::Both { local, remote } => local.time.max(remote.time),
                    };
                    if live_time.is_some_and(|t| t >= del_time) {
                        prop_assert!(cd_live_out.contains(&entry.key_id));
                        prop_assert!(!cd_del_out.contains(&entry.key_id));
                    } else {
                        prop_assert!(!cd_live_out.contains(&entry.key_id));
                        prop_assert!(cd_del_out.contains(&entry.key_id));
                    }
                } else {
                    prop_assert!(cd_live_out.contains(&entry.key_id));
                }
            }

            // Custom icons: strict '>' required to beat tombstone; untombstoned never vanish.
            let mut icon_del: BTreeMap<EntryId, UnixSeconds> = BTreeMap::new();
            for d in input.custom_icons.deleted_local.iter().chain(&input.custom_icons.deleted_remote) {
                icon_del.entry(d.id).and_modify(|t| *t = (*t).max(d.time)).or_insert(d.time);
            }
            let icon_live_out: BTreeSet<EntryId> = out.custom_icons.items.iter().map(|i| i.id).collect();
            let icon_del_out: BTreeSet<EntryId> = out.custom_icons.deleted.iter().map(|d| d.id).collect();
            for item in &input.custom_icons.items {
                if icon_del.contains_key(&item.id) {
                    let del_time = icon_del[&item.id];
                    let live_time = match item.sides {
                        MetadataSides::LocalOnly(s) | MetadataSides::RemoteOnly(s) => s.time,
                        MetadataSides::Both { local, remote } => local.time.max(remote.time),
                    };
                    if live_time.is_some_and(|t| t > del_time) {
                        prop_assert!(icon_live_out.contains(&item.id));
                        prop_assert!(!icon_del_out.contains(&item.id));
                    } else {
                        prop_assert!(!icon_live_out.contains(&item.id));
                        prop_assert!(icon_del_out.contains(&item.id));
                    }
                } else {
                    prop_assert!(icon_live_out.contains(&item.id));
                }
            }

            // Groups: valid acyclic surviving forest, no dangling parents, roots always survive.
            let grp_parents: BTreeMap<EntryId, Option<EntryId>> =
                out.groups.items.iter().map(|g| (g.id, g.parent_id)).collect();
            let grp_del_out: BTreeSet<EntryId> = out.groups.deleted.iter().map(|d| d.id).collect();
            for (&id, &parent_opt) in &grp_parents {
                prop_assert!(!grp_del_out.contains(&id));
                let mut seen = BTreeSet::new();
                let mut cur = Some(id);
                while let Some(node) = cur {
                    prop_assert!(seen.insert(node), "cycle detected in output group forest");
                    prop_assert!(grp_parents.contains_key(&node), "dangling parent in output group forest");
                    cur = grp_parents[&node];
                }
                let _ = parent_opt;
            }

            let mut grp_del: BTreeMap<EntryId, UnixSeconds> = BTreeMap::new();
            for d in input.groups.deleted_local.iter().chain(&input.groups.deleted_remote) {
                grp_del.entry(d.id).and_modify(|t| *t = (*t).max(d.time)).or_insert(d.time);
            }
            let surviving_parents: BTreeSet<EntryId> = grp_parents.values().filter_map(|p| *p).collect();
            for item in &input.groups.items {
                let (is_root, has_live, win_time) = match item.sides {
                    MetadataSides::LocalOnly(s) | MetadataSides::RemoteOnly(s) => {
                        (s.parent_id.is_none(), s.has_live_entries, s.time)
                    }
                    MetadataSides::Both { local, remote } => (
                        local.parent_id.is_none(),
                        local.has_live_entries || remote.has_live_entries,
                        local.time.max(remote.time),
                    ),
                };
                if is_root || has_live || surviving_parents.contains(&item.id) || !grp_del.contains_key(&item.id) {
                    prop_assert!(grp_parents.contains_key(&item.id));
                    prop_assert!(!grp_del_out.contains(&item.id));
                } else {
                    let del_time = grp_del[&item.id];
                    if win_time >= del_time {
                        prop_assert!(grp_parents.contains_key(&item.id));
                        prop_assert!(!grp_del_out.contains(&item.id));
                    } else {
                        prop_assert!(!grp_parents.contains_key(&item.id));
                        prop_assert!(grp_del_out.contains(&item.id));
                    }
                }
            }
        }
    }
}

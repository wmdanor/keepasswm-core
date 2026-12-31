#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use keepasswm_core_merge::{
        CustomDataEntryInput, CustomDataMergeInput, CustomIconInput, CustomIconsMergeInput,
        DeletedCustomData, DeletedEntry, Digest, EntryId, GroupInput, GroupsMergeInput,
        MasterKeyInput, MasterKeySelection, MergeChanges, MetadataMergeInput, MetadataSides,
        ScalarFieldInput, ScalarFieldSide, SideCustomData, SideCustomIcon, SideGroup, UnixSeconds,
        VaultScalarFieldsInput, plan_metadata_merge,
    };
    use serde::Deserialize;
    use serde_json::Value;

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct MetadataCaseFile {
        id: String,
        #[serde(rename = "description")]
        _description: String,
        rules: u32,
        kind: String,
        input: MetadataMergeInput,
        expected: Value,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct BadInputRequest {
        op: String,
        rules: u32,
        input: Value,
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
            .join("merge_metadata")
    }

    fn sorted_case_paths() -> Vec<PathBuf> {
        let mut paths: Vec<PathBuf> = fs::read_dir(cases_dir())
            .expect("cases/merge_metadata directory must exist")
            .map(|entry| entry.expect("dir entry").path())
            .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("json"))
            .collect();
        paths.sort();
        paths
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

    fn run_metadata_case(case: &MetadataCaseFile) {
        assert_eq!(case.rules, 1);
        assert_eq!(case.kind, "metadata_merge");

        let actual = plan_metadata_merge(&case.input)
            .unwrap_or_else(|err| panic!("{}: merge failed: {err}", case.id));
        let actual_json = serde_json::to_value(&actual).expect("serialize metadata output");
        assert_eq!(actual_json, case.expected, "{}: output mismatch", case.id);

        // Verify symmetry when master_key is not an intentional equal-second tie.
        let mk = case.input.master_key;
        if !(mk.keys_differ && mk.local_changed == mk.remote_changed) {
            let swapped = plan_metadata_merge(&swap_input(&case.input))
                .unwrap_or_else(|err| panic!("{}: swapped merge failed: {err}", case.id));

            assert_eq!(
                actual.changes.local_changed(),
                swapped.changes.remote_changed(),
                "{}: swapped local_changed",
                case.id
            );
            assert_eq!(
                actual.changes.remote_changed(),
                swapped.changes.local_changed(),
                "{}: swapped remote_changed",
                case.id
            );
            assert_eq!(
                actual.custom_data.deleted, swapped.custom_data.deleted,
                "{}: swapped custom_data.deleted",
                case.id
            );
            assert_eq!(
                actual.custom_icons.deleted, swapped.custom_icons.deleted,
                "{}: swapped custom_icons.deleted",
                case.id
            );
            assert_eq!(
                actual.groups.deleted, swapped.groups.deleted,
                "{}: swapped groups.deleted",
                case.id
            );
            match (actual.master_key.selection, swapped.master_key.selection) {
                (MasterKeySelection::KeepSame, MasterKeySelection::KeepSame)
                | (MasterKeySelection::UseLocal, MasterKeySelection::UseRemote)
                | (MasterKeySelection::UseRemote, MasterKeySelection::UseLocal) => {}
                other => panic!("{}: asymmetric master_key selection: {other:?}", case.id),
            }
        }
    }

    fn run_bad_input_case(case: &BadInputCaseFile) {
        assert_eq!(case.rules, 1);
        assert_eq!(case.kind, "bad_input");
        assert_eq!(case.expected_status, "BAD_INPUT");
        assert_eq!(case.request.op, "merge.plan_metadata");
        assert_eq!(case.request.rules, 1);
        match serde_json::from_value::<MetadataMergeInput>(case.request.input.clone()) {
            Err(_) => {
                assert_eq!(
                    case.id, "18_bad_input_missing_both_sides",
                    "{}: unexpected deserialization failure",
                    case.id
                );
            }
            Ok(parsed) => {
                assert!(
                    plan_metadata_merge(&parsed).is_err(),
                    "{}: expected rejection",
                    case.id
                );
            }
        }
    }

    #[test]
    fn all_shared_metadata_cases_pass() {
        let mut ran_merge = 0_usize;
        let mut ran_bad = 0_usize;

        for path in sorted_case_paths() {
            let raw = fs::read_to_string(&path).expect("read case json");
            let probe: Value = serde_json::from_str(&raw).expect("valid json");
            let kind = probe["kind"].as_str().expect("case kind string");

            match kind {
                "metadata_merge" => {
                    let case: MetadataCaseFile = serde_json::from_str(&raw)
                        .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));
                    run_metadata_case(&case);
                    ran_merge = ran_merge.saturating_add(1);
                }
                "bad_input" => {
                    let case: BadInputCaseFile = serde_json::from_str(&raw)
                        .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));
                    run_bad_input_case(&case);
                    ran_bad = ran_bad.saturating_add(1);
                }
                other => panic!("unexpected case kind {other} in {}", path.display()),
            }
        }

        assert_eq!(ran_merge, 12);
        assert_eq!(ran_bad, 6);
    }

    fn empty_metadata_input(t1: UnixSeconds, d1: Digest) -> MetadataMergeInput {
        let scalar = ScalarFieldInput {
            local: ScalarFieldSide {
                time: t1,
                value_digest: d1,
            },
            remote: ScalarFieldSide {
                time: t1,
                value_digest: d1,
            },
        };
        MetadataMergeInput {
            custom_data: CustomDataMergeInput {
                entries: vec![],
                deleted_local: vec![],
                deleted_remote: vec![],
            },
            custom_icons: CustomIconsMergeInput {
                items: vec![],
                deleted_local: vec![],
                deleted_remote: vec![],
            },
            groups: GroupsMergeInput {
                items: vec![],
                deleted_local: vec![],
                deleted_remote: vec![],
            },
            master_key: MasterKeyInput {
                keys_differ: false,
                local_changed: t1,
                remote_changed: t1,
            },
            fields: VaultScalarFieldsInput {
                name: scalar,
                description: scalar,
                default_user_name: scalar,
                settings: scalar,
            },
        }
    }

    #[test]
    fn custom_data_side_change_flags_detect_every_difference() {
        let t1 = UnixSeconds::new(1_766_700_000).unwrap();
        let t2 = UnixSeconds::new(1_766_700_010).unwrap();
        let d1 = Digest::from_bytes([0x11; 32]);
        let d2 = Digest::from_bytes([0x22; 32]);
        let make = || empty_metadata_input(t1, d1);
        let cd = |time, value_digest| SideCustomData { time, value_digest };

        let mut digest_diff = make();
        digest_diff.custom_data.entries.push(CustomDataEntryInput {
            key_id: d1,
            sides: MetadataSides::Both {
                local: cd(Some(t1), d1),
                remote: cd(Some(t1), d2),
            },
        });
        let mut time_diff = make();
        time_diff.custom_data.entries.push(CustomDataEntryInput {
            key_id: d1,
            sides: MetadataSides::Both {
                local: cd(Some(t2), d1),
                remote: cd(Some(t1), d1),
            },
        });
        let mut live_len_diff = make();
        live_len_diff
            .custom_data
            .entries
            .push(CustomDataEntryInput {
                key_id: d1,
                sides: MetadataSides::LocalOnly(cd(Some(t1), d1)),
            });
        let mut del_len_diff = make();
        del_len_diff
            .custom_data
            .deleted_local
            .push(DeletedCustomData {
                key_id: d1,
                time: t1,
            });
        let mut del_time_diff = make();
        del_time_diff
            .custom_data
            .deleted_local
            .push(DeletedCustomData {
                key_id: d1,
                time: t1,
            });
        del_time_diff
            .custom_data
            .deleted_remote
            .push(DeletedCustomData {
                key_id: d1,
                time: t2,
            });
        let mut identical = make();
        identical.custom_data.entries.push(CustomDataEntryInput {
            key_id: d1,
            sides: MetadataSides::Both {
                local: cd(Some(t1), d1),
                remote: cd(Some(t1), d1),
            },
        });
        identical.custom_data.deleted_local.push(DeletedCustomData {
            key_id: d2,
            time: t1,
        });
        identical
            .custom_data
            .deleted_remote
            .push(DeletedCustomData {
                key_id: d2,
                time: t1,
            });

        for (input, expected) in [
            (digest_diff, MergeChanges::LocalOnly),
            (time_diff, MergeChanges::RemoteOnly),
            (live_len_diff, MergeChanges::RemoteOnly),
            (del_len_diff, MergeChanges::RemoteOnly),
            (del_time_diff, MergeChanges::LocalOnly),
            (identical, MergeChanges::Neither),
        ] {
            let out = plan_metadata_merge(&input).unwrap();
            assert_eq!(out.custom_data.changes, expected);
            assert_eq!(out.changes, expected);
        }
    }

    #[test]
    fn custom_icons_side_change_flags_detect_every_difference() {
        let t1 = UnixSeconds::new(1_766_700_000).unwrap();
        let t2 = UnixSeconds::new(1_766_700_010).unwrap();
        let d1 = Digest::from_bytes([0x11; 32]);
        let d2 = Digest::from_bytes([0x22; 32]);
        let id1 = EntryId::from_bytes([0x01; 16]);
        let id2 = EntryId::from_bytes([0x02; 16]);
        let make = || empty_metadata_input(t1, d1);
        let ic = |time, content_digest| SideCustomIcon {
            time,
            content_digest,
        };

        let mut digest_diff = make();
        digest_diff.custom_icons.items.push(CustomIconInput {
            id: id1,
            sides: MetadataSides::Both {
                local: ic(Some(t1), d1),
                remote: ic(Some(t1), d2),
            },
        });
        let mut time_diff = make();
        time_diff.custom_icons.items.push(CustomIconInput {
            id: id1,
            sides: MetadataSides::Both {
                local: ic(Some(t2), d1),
                remote: ic(Some(t1), d1),
            },
        });
        let mut live_len_diff = make();
        live_len_diff.custom_icons.items.push(CustomIconInput {
            id: id1,
            sides: MetadataSides::LocalOnly(ic(Some(t1), d1)),
        });
        let mut del_len_diff = make();
        del_len_diff
            .custom_icons
            .deleted_remote
            .push(DeletedEntry { id: id2, time: t1 });
        let mut del_time_diff = make();
        del_time_diff
            .custom_icons
            .deleted_local
            .push(DeletedEntry { id: id2, time: t2 });
        del_time_diff
            .custom_icons
            .deleted_remote
            .push(DeletedEntry { id: id2, time: t1 });
        let mut identical = make();
        identical.custom_icons.items.push(CustomIconInput {
            id: id1,
            sides: MetadataSides::Both {
                local: ic(Some(t1), d1),
                remote: ic(Some(t1), d1),
            },
        });
        identical
            .custom_icons
            .deleted_local
            .push(DeletedEntry { id: id2, time: t1 });
        identical
            .custom_icons
            .deleted_remote
            .push(DeletedEntry { id: id2, time: t1 });

        for (input, expected) in [
            (digest_diff, MergeChanges::LocalOnly),
            (time_diff, MergeChanges::RemoteOnly),
            (live_len_diff, MergeChanges::RemoteOnly),
            (del_len_diff, MergeChanges::LocalOnly),
            (del_time_diff, MergeChanges::RemoteOnly),
            (identical, MergeChanges::Neither),
        ] {
            let out = plan_metadata_merge(&input).unwrap();
            assert_eq!(out.custom_icons.changes, expected);
            assert_eq!(out.changes, expected);
        }
    }

    #[test]
    fn groups_side_change_flags_detect_every_difference() {
        let t1 = UnixSeconds::new(1_766_700_000).unwrap();
        let t2 = UnixSeconds::new(1_766_700_010).unwrap();
        let d1 = Digest::from_bytes([0x11; 32]);
        let d2 = Digest::from_bytes([0x22; 32]);
        let id1 = EntryId::from_bytes([0x01; 16]);
        let id2 = EntryId::from_bytes([0x02; 16]);
        let make = || empty_metadata_input(t1, d1);
        let grp = |time, location_changed, properties_digest, has_children| SideGroup {
            time,
            location_changed,
            properties_digest,
            has_children,
        };

        let mut props_diff = make();
        props_diff.groups.items.push(GroupInput {
            id: id1,
            sides: MetadataSides::Both {
                local: grp(t1, t1, d1, false),
                remote: grp(t1, t1, d2, false),
            },
        });
        let mut time_diff = make();
        time_diff.groups.items.push(GroupInput {
            id: id1,
            sides: MetadataSides::Both {
                local: grp(t2, t1, d1, false),
                remote: grp(t1, t1, d1, false),
            },
        });
        let mut loc_diff = make();
        loc_diff.groups.items.push(GroupInput {
            id: id1,
            sides: MetadataSides::Both {
                local: grp(t1, t1, d1, false),
                remote: grp(t1, t2, d1, false),
            },
        });
        let mut live_len_diff = make();
        live_len_diff.groups.items.push(GroupInput {
            id: id1,
            sides: MetadataSides::RemoteOnly(grp(t1, t1, d1, false)),
        });
        let mut del_len_diff = make();
        del_len_diff
            .groups
            .deleted_local
            .push(DeletedEntry { id: id2, time: t1 });
        let mut del_time_diff = make();
        del_time_diff
            .groups
            .deleted_local
            .push(DeletedEntry { id: id2, time: t1 });
        del_time_diff
            .groups
            .deleted_remote
            .push(DeletedEntry { id: id2, time: t2 });
        let mut identical = make();
        identical.groups.items.push(GroupInput {
            id: id1,
            sides: MetadataSides::Both {
                local: grp(t1, t1, d1, false),
                remote: grp(t1, t1, d1, true),
            },
        });
        identical
            .groups
            .deleted_local
            .push(DeletedEntry { id: id2, time: t1 });
        identical
            .groups
            .deleted_remote
            .push(DeletedEntry { id: id2, time: t1 });

        for (input, expected) in [
            (props_diff, MergeChanges::LocalOnly),
            (time_diff, MergeChanges::RemoteOnly),
            (loc_diff, MergeChanges::LocalOnly),
            (live_len_diff, MergeChanges::LocalOnly),
            (del_len_diff, MergeChanges::RemoteOnly),
            (del_time_diff, MergeChanges::LocalOnly),
            (identical, MergeChanges::Neither),
        ] {
            let out = plan_metadata_merge(&input).unwrap();
            assert_eq!(out.groups.changes, expected);
            assert_eq!(out.changes, expected);
        }
    }
}

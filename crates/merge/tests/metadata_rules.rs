#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use keepasswm_core_merge::{
        CustomDataEntryInput, CustomDataMergeInput, CustomIconInput, CustomIconsMergeInput,
        GroupInput, GroupsMergeInput, MasterKeyInput, MasterKeySelection, MetadataMergeInput,
        MetadataSides, ScalarFieldInput, VaultScalarFieldsInput, plan_metadata_merge,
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
}

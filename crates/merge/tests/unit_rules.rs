#[cfg(test)]
mod tests {
    use keepasswm_core_merge::{
        DeletedEntry, Digest, EntryId, EntryInput, EntrySides, EntrySize, HistoryLimit,
        HistoryLimits, InputRevision, MAX_TIME, MIN_TIME, MergeChanges, MergeError, MergeInput,
        RevisionSource, Side, SideChange, SideEntry, UnixSeconds, merge_live_entry, plan_merge,
    };

    fn id_with_byte(b: u8) -> EntryId {
        EntryId::from_bytes([b; 16])
    }

    fn digest_with_byte(b: u8) -> Digest {
        Digest::from_bytes([b; 32])
    }

    fn rev(time: i64, digest_byte: u8, size: u64) -> InputRevision {
        InputRevision {
            time: UnixSeconds::new(time).unwrap(),
            digest: digest_with_byte(digest_byte),
            size: EntrySize::new(size),
        }
    }

    fn unlimited_limits() -> HistoryLimits {
        HistoryLimits {
            history_max_items: HistoryLimit::Unlimited,
            history_max_size: HistoryLimit::Unlimited,
        }
    }

    #[test]
    fn entry_id_and_digest_hex_validation_and_round_trip() {
        let valid_id_hex = "0123456789abcdef0123456789abcdef";
        let parsed_id = EntryId::parse_hex(valid_id_hex).unwrap();
        assert_eq!(parsed_id.to_hex_string(), valid_id_hex);
        assert_eq!(parsed_id.to_string(), valid_id_hex);
        assert_eq!(parsed_id.as_bytes()[0], 0x01);
        assert_eq!(parsed_id.as_bytes()[15], 0xef);
        assert_eq!(
            serde_json::to_string(&parsed_id).unwrap(),
            format!("\"{valid_id_hex}\"")
        );
        assert_eq!(
            serde_json::from_str::<EntryId>(&format!("\"{valid_id_hex}\"")).unwrap(),
            parsed_id
        );

        let bad_ids = [
            "",
            "0123456789abcdef0123456789abcde",
            "0123456789abcdef0123456789abcd",
            "0123456789abcdef0123456789abcdef0",
            "0123456789abcdef0123456789abcdef00",
            "0123456789ABCDEF0123456789abcdef",
            "0123456789abcdef0123456789abcdeg",
            "/123456789abcdef0123456789abcdef",
            ":123456789abcdef0123456789abcdef",
            "`123456789abcdef0123456789abcdef",
            "+123456789abcdef0123456789abcdef",
            " 123456789abcdef0123456789abcdef",
        ];
        for bad in bad_ids {
            assert_eq!(
                EntryId::parse_hex(bad),
                Err(MergeError::InvalidEntryId),
                "{bad}"
            );
            assert!(serde_json::from_str::<EntryId>(&format!("\"{bad}\"")).is_err());
        }

        let valid_digest_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let parsed_digest = Digest::parse_hex(valid_digest_hex).unwrap();
        assert_eq!(parsed_digest.to_hex_string(), valid_digest_hex);
        assert_eq!(parsed_digest.to_string(), valid_digest_hex);
        assert_eq!(parsed_digest.as_bytes()[0], 0x01);
        assert_eq!(parsed_digest.as_bytes()[31], 0xef);
        assert_eq!(
            serde_json::to_string(&parsed_digest).unwrap(),
            format!("\"{valid_digest_hex}\"")
        );
        assert_eq!(
            serde_json::from_str::<Digest>(&format!("\"{valid_digest_hex}\"")).unwrap(),
            parsed_digest
        );

        assert!(digest_with_byte(0x09) < digest_with_byte(0x0a));
        assert!(digest_with_byte(0x7f) < digest_with_byte(0x80));
        assert!(digest_with_byte(0x80) < digest_with_byte(0xff));

        let bad_digests = [
            "",
            "0123456789abcdef0123456789abcdef",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0",
            "A123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "z123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ];
        for bad in bad_digests {
            assert_eq!(
                Digest::parse_hex(bad),
                Err(MergeError::InvalidDigest),
                "{bad}"
            );
            assert!(serde_json::from_str::<Digest>(&format!("\"{bad}\"")).is_err());
        }
    }

    #[test]
    fn unix_seconds_range_and_prev_boundaries() {
        let min = UnixSeconds::new(MIN_TIME).unwrap();
        let max = UnixSeconds::new(MAX_TIME).unwrap();
        assert_eq!(min.get(), MIN_TIME);
        assert_eq!(max.get(), MAX_TIME);
        assert_eq!(min.checked_prev(), None);
        assert_eq!(
            UnixSeconds::new(MIN_TIME.checked_add(1).unwrap())
                .unwrap()
                .checked_prev(),
            Some(min)
        );
        assert_eq!(
            max.checked_prev(),
            Some(UnixSeconds::new(MAX_TIME.checked_sub(1).unwrap()).unwrap())
        );

        assert_eq!(
            UnixSeconds::new(MIN_TIME.checked_sub(1).unwrap()),
            Err(MergeError::TimeOutOfRange)
        );
        assert_eq!(
            UnixSeconds::new(MAX_TIME.checked_add(1).unwrap()),
            Err(MergeError::TimeOutOfRange)
        );
        assert_eq!(UnixSeconds::new(i64::MIN), Err(MergeError::TimeOutOfRange));
        assert_eq!(UnixSeconds::new(i64::MAX), Err(MergeError::TimeOutOfRange));

        assert_eq!(serde_json::to_string(&min).unwrap(), MIN_TIME.to_string());
        assert_eq!(
            serde_json::from_str::<UnixSeconds>(&MIN_TIME.to_string()).unwrap(),
            min
        );
        assert!(
            serde_json::from_str::<UnixSeconds>(&MIN_TIME.checked_sub(1).unwrap().to_string())
                .is_err()
        );
        assert!(
            serde_json::from_str::<UnixSeconds>(&MAX_TIME.checked_add(1).unwrap().to_string())
                .is_err()
        );
    }

    #[test]
    fn history_limit_parsing_comparison_and_serialization() {
        assert_eq!(HistoryLimit::from_raw(-1), Ok(HistoryLimit::Unlimited));
        assert_eq!(HistoryLimit::from_raw(0), Ok(HistoryLimit::Finite(0)));
        assert_eq!(
            HistoryLimit::from_raw(i64::MAX),
            Ok(HistoryLimit::Finite(u64::try_from(i64::MAX).unwrap()))
        );
        assert_eq!(
            HistoryLimit::from_raw(-2),
            Err(MergeError::InvalidHistoryLimit)
        );
        assert_eq!(
            HistoryLimit::from_raw(i64::MIN),
            Err(MergeError::InvalidHistoryLimit)
        );

        assert!(HistoryLimit::Finite(0).is_zero());
        assert!(!HistoryLimit::Finite(1).is_zero());
        assert!(!HistoryLimit::Unlimited.is_zero());

        assert!(HistoryLimit::Unlimited.allows_len(0));
        assert!(HistoryLimit::Unlimited.allows_len(usize::MAX));
        assert!(!HistoryLimit::Finite(0).allows_len(0));
        assert!(HistoryLimit::Finite(1).allows_len(0));
        assert!(!HistoryLimit::Finite(1).allows_len(1));

        assert!(HistoryLimit::Unlimited.allows_total_size(u128::MAX));
        assert!(HistoryLimit::Finite(0).allows_total_size(0));
        assert!(!HistoryLimit::Finite(0).allows_total_size(1));
        assert!(HistoryLimit::Finite(100).allows_total_size(100));
        assert!(!HistoryLimit::Finite(100).allows_total_size(101));

        assert_eq!(
            HistoryLimit::Unlimited.more_generous(HistoryLimit::Unlimited),
            HistoryLimit::Unlimited
        );
        assert_eq!(
            HistoryLimit::Unlimited.more_generous(HistoryLimit::Finite(10)),
            HistoryLimit::Unlimited
        );
        assert_eq!(
            HistoryLimit::Finite(10).more_generous(HistoryLimit::Unlimited),
            HistoryLimit::Unlimited
        );
        assert_eq!(
            HistoryLimit::Finite(10).more_generous(HistoryLimit::Finite(25)),
            HistoryLimit::Finite(25)
        );
        assert_eq!(
            HistoryLimit::Finite(25).more_generous(HistoryLimit::Finite(10)),
            HistoryLimit::Finite(25)
        );

        assert_eq!(
            serde_json::to_string(&HistoryLimit::Unlimited).unwrap(),
            "-1"
        );
        assert_eq!(
            serde_json::to_string(&HistoryLimit::Finite(42)).unwrap(),
            "42"
        );
        assert!(serde_json::to_string(&HistoryLimit::Finite(u64::MAX)).is_err());
        assert_eq!(
            serde_json::from_str::<HistoryLimit>("-1").unwrap(),
            HistoryLimit::Unlimited
        );
        assert_eq!(
            serde_json::from_str::<HistoryLimit>("0").unwrap(),
            HistoryLimit::Finite(0)
        );
        assert!(serde_json::from_str::<HistoryLimit>("-2").is_err());
    }

    #[test]
    fn merge_changes_and_error_display_cover_all_variants() {
        let neither = MergeChanges::from_sides(SideChange::Unchanged, SideChange::Unchanged);
        assert_eq!(neither, MergeChanges::Neither);
        assert!(!neither.local_changed());
        assert!(!neither.remote_changed());

        let local_only = MergeChanges::from_sides(SideChange::Changed, SideChange::Unchanged);
        assert_eq!(local_only, MergeChanges::LocalOnly);
        assert!(local_only.local_changed());
        assert!(!local_only.remote_changed());

        let remote_only = MergeChanges::from_sides(SideChange::Unchanged, SideChange::Changed);
        assert_eq!(remote_only, MergeChanges::RemoteOnly);
        assert!(!remote_only.local_changed());
        assert!(remote_only.remote_changed());

        let both = MergeChanges::from_sides(SideChange::Changed, SideChange::Changed);
        assert_eq!(both, MergeChanges::Both);
        assert!(both.local_changed());
        assert!(both.remote_changed());

        assert_eq!(
            EntrySides::from_options(None, None),
            Err(MergeError::MissingBothSides)
        );

        let all_errors = [
            MergeError::InvalidEntryId,
            MergeError::InvalidDigest,
            MergeError::TimeOutOfRange,
            MergeError::InvalidHistoryLimit,
            MergeError::DuplicateEntryId,
            MergeError::DuplicateDeletedId,
            MergeError::SameSideLiveAndDeleted,
            MergeError::MissingBothSides,
            MergeError::InconsistentDigestSize,
            MergeError::TimestampClampUnderflow,
            MergeError::HistorySlotsExhausted,
            MergeError::InvalidGroupTree,
        ];
        for err in all_errors {
            assert_ne!(err.to_string(), "");
        }
    }

    #[test]
    fn rejects_duplicate_entry_ids_and_inconsistent_digest_sizes() {
        let entry = EntryInput {
            id: id_with_byte(1),
            sides: EntrySides::LocalOnly(SideEntry {
                current: rev(100, 1, 50),
                history: vec![],
            }),
        };
        let dup_input = MergeInput {
            limits_local: unlimited_limits(),
            limits_remote: unlimited_limits(),
            entries: vec![entry.clone(), entry],
            deleted_local: vec![],
            deleted_remote: vec![],
        };
        assert_eq!(plan_merge(&dup_input), Err(MergeError::DuplicateEntryId));

        let zero_items_limits = HistoryLimits {
            history_max_items: HistoryLimit::Finite(0),
            history_max_size: HistoryLimit::Unlimited,
        };
        let bad_sides = EntrySides::Both {
            local: SideEntry {
                current: rev(200, 5, 50),
                history: vec![],
            },
            remote: SideEntry {
                current: rev(100, 5, 60),
                history: vec![],
            },
        };
        assert_eq!(
            merge_live_entry(id_with_byte(2), &bad_sides, zero_items_limits),
            Err(MergeError::InconsistentDigestSize)
        );

        let bad_single_side = EntrySides::LocalOnly(SideEntry {
            current: rev(200, 5, 50),
            history: vec![rev(100, 5, 51)],
        });
        assert_eq!(
            merge_live_entry(id_with_byte(3), &bad_single_side, unlimited_limits()),
            Err(MergeError::InconsistentDigestSize)
        );
    }

    #[test]
    fn deduplication_representative_tie_break_order_matches_section_6_3_step_3() {
        // 1. Local history beats remote current at identical effective_time (side before kind)
        let sides = EntrySides::Both {
            local: SideEntry {
                current: rev(200, 0x99, 50),
                history: vec![rev(150, 0x10, 50)],
            },
            remote: SideEntry {
                current: rev(150, 0x10, 50),
                history: vec![],
            },
        };
        let out = merge_live_entry(id_with_byte(1), &sides, unlimited_limits()).unwrap();
        assert_eq!(out.entry.history.len(), 1);
        assert_eq!(
            out.entry.history[0].source,
            RevisionSource::History {
                side: Side::Local,
                index: 0
            }
        );

        // 2. Local current beats local history at identical effective_time (kind before index)
        let sides = EntrySides::Both {
            local: SideEntry {
                current: rev(150, 0x10, 50),
                history: vec![rev(150, 0x10, 50)],
            },
            remote: SideEntry {
                current: rev(200, 0x99, 50),
                history: vec![],
            },
        };
        let out = merge_live_entry(id_with_byte(1), &sides, unlimited_limits()).unwrap();
        assert_eq!(out.entry.history.len(), 1);
        assert_eq!(
            out.entry.history[0].source,
            RevisionSource::Current { side: Side::Local }
        );

        // 3. Lower history index beats higher history index on same side at same effective_time
        let sides = EntrySides::LocalOnly(SideEntry {
            current: rev(200, 0x99, 50),
            history: vec![rev(120, 0x10, 50), rev(120, 0x10, 50)],
        });
        let out = merge_live_entry(id_with_byte(1), &sides, unlimited_limits()).unwrap();
        assert_eq!(out.entry.history.len(), 1);
        assert_eq!(
            out.entry.history[0].source,
            RevisionSource::History {
                side: Side::Local,
                index: 0
            }
        );

        // 4. Higher effective_time overrides local-before-remote tie-breaker
        let sides = EntrySides::Both {
            local: SideEntry {
                current: rev(200, 0x99, 50),
                history: vec![rev(110, 0x10, 50)],
            },
            remote: SideEntry {
                current: rev(150, 0x10, 50),
                history: vec![],
            },
        };
        let out = merge_live_entry(id_with_byte(1), &sides, unlimited_limits()).unwrap();
        assert_eq!(out.entry.history.len(), 1);
        assert_eq!(out.entry.history[0].time.get(), 150);
        assert_eq!(
            out.entry.history[0].source,
            RevisionSource::Current { side: Side::Remote }
        );
    }

    #[test]
    fn min_time_slot_exhaustion_and_greedy_skip_interaction() {
        let min_plus_1 = MIN_TIME.checked_add(1).unwrap();
        let sides_two_fitting = EntrySides::LocalOnly(SideEntry {
            current: rev(min_plus_1, 0xff, 50),
            history: vec![rev(MIN_TIME, 0x20, 50), rev(MIN_TIME, 0x10, 50)],
        });
        assert_eq!(
            merge_live_entry(id_with_byte(1), &sides_two_fitting, unlimited_limits()),
            Err(MergeError::HistorySlotsExhausted)
        );

        let limit_one = HistoryLimits {
            history_max_items: HistoryLimit::Finite(1),
            history_max_size: HistoryLimit::Unlimited,
        };
        let ok_one = merge_live_entry(id_with_byte(1), &sides_two_fitting, limit_one).unwrap();
        assert_eq!(ok_one.entry.history.len(), 1);
        assert_eq!(ok_one.entry.history[0].time.get(), MIN_TIME);
        assert_eq!(ok_one.entry.history[0].digest, digest_with_byte(0x20));

        let sides_second_oversized = EntrySides::LocalOnly(SideEntry {
            current: rev(min_plus_1, 0xff, 50),
            history: vec![rev(MIN_TIME, 0x20, 50), rev(MIN_TIME, 0x10, 200)],
        });
        let size_limit = HistoryLimits {
            history_max_items: HistoryLimit::Finite(2),
            history_max_size: HistoryLimit::Finite(100),
        };
        let ok_skip =
            merge_live_entry(id_with_byte(1), &sides_second_oversized, size_limit).unwrap();
        assert_eq!(ok_skip.entry.history.len(), 1);
        assert_eq!(ok_skip.entry.history[0].time.get(), MIN_TIME);
        assert_eq!(ok_skip.entry.history[0].digest, digest_with_byte(0x20));

        let sides_zero_size = EntrySides::LocalOnly(SideEntry {
            current: rev(200, 0xff, 50),
            history: vec![rev(100, 0x20, 0), rev(150, 0x30, 10)],
        });
        let zero_size_limit = HistoryLimits {
            history_max_items: HistoryLimit::Finite(5),
            history_max_size: HistoryLimit::Finite(0),
        };
        let ok_zero_size =
            merge_live_entry(id_with_byte(1), &sides_zero_size, zero_size_limit).unwrap();
        assert_eq!(ok_zero_size.entry.history.len(), 1);
        assert_eq!(ok_zero_size.entry.history[0].digest, digest_with_byte(0x20));
        assert_eq!(ok_zero_size.entry.history[0].size.get(), 0);
    }

    #[test]
    fn single_sided_entries_and_multi_entry_ordering_and_counters() {
        let input = MergeInput {
            limits_local: HistoryLimits {
                history_max_items: HistoryLimit::Finite(0),
                history_max_size: HistoryLimit::Unlimited,
            },
            limits_remote: HistoryLimits {
                history_max_items: HistoryLimit::Finite(0),
                history_max_size: HistoryLimit::Unlimited,
            },
            entries: vec![
                EntryInput {
                    id: id_with_byte(0x03),
                    sides: EntrySides::RemoteOnly(SideEntry {
                        current: rev(100, 0x01, 50),
                        history: vec![],
                    }),
                },
                EntryInput {
                    id: id_with_byte(0x02),
                    sides: EntrySides::Both {
                        local: SideEntry {
                            current: rev(200, 0x02, 50),
                            history: vec![],
                        },
                        remote: SideEntry {
                            current: rev(100, 0x03, 50),
                            history: vec![],
                        },
                    },
                },
                EntryInput {
                    id: id_with_byte(0x01),
                    sides: EntrySides::Both {
                        local: SideEntry {
                            current: rev(100, 0x04, 50),
                            history: vec![],
                        },
                        remote: SideEntry {
                            current: rev(200, 0x05, 50),
                            history: vec![],
                        },
                    },
                },
            ],
            deleted_local: vec![],
            deleted_remote: vec![],
        };

        let out = plan_merge(&input).unwrap();
        assert_eq!(
            out.entries.iter().map(|e| e.id).collect::<Vec<_>>(),
            vec![id_with_byte(0x01), id_with_byte(0x02), id_with_byte(0x03)]
        );
        assert_eq!(out.deleted, Vec::new());
        assert_eq!(out.losing_edits_trimmed, 2);
        assert_eq!(out.changes, MergeChanges::Both);
        assert_eq!(
            out.entries[2].current.source,
            RevisionSource::Current { side: Side::Remote }
        );
    }

    #[test]
    fn local_only_entry_with_unsorted_history_is_unchanged_when_already_canonical() {
        let input = MergeInput {
            limits_local: unlimited_limits(),
            limits_remote: unlimited_limits(),
            entries: vec![EntryInput {
                id: id_with_byte(0xaa),
                sides: EntrySides::LocalOnly(SideEntry {
                    current: rev(300, 0x03, 50),
                    history: vec![rev(200, 0x02, 50), rev(100, 0x01, 50)],
                }),
            }],
            deleted_local: vec![],
            deleted_remote: vec![],
        };
        let out = plan_merge(&input).unwrap();
        assert_eq!(out.changes, MergeChanges::RemoteOnly);
        assert!(!out.changes.local_changed());
        assert!(out.changes.remote_changed());
        assert_eq!(out.entries[0].history[0].time.get(), 100);
        assert_eq!(out.entries[0].history[1].time.get(), 200);
    }

    #[test]
    fn identical_content_different_second_does_not_create_loser_or_increment_trimmed() {
        let sides = EntrySides::Both {
            local: SideEntry {
                current: rev(100, 0x42, 50),
                history: vec![],
            },
            remote: SideEntry {
                current: rev(200, 0x42, 50),
                history: vec![],
            },
        };
        let zero_items = HistoryLimits {
            history_max_items: HistoryLimit::Finite(0),
            history_max_size: HistoryLimit::Unlimited,
        };
        let out = merge_live_entry(id_with_byte(0x10), &sides, zero_items).unwrap();
        assert_eq!(
            out.entry.current.source,
            RevisionSource::Current { side: Side::Remote }
        );
        assert_eq!(out.entry.current.time.get(), 200);
        assert!(!out.losing_edit_trimmed);
    }

    #[test]
    fn displaced_loser_and_older_item_skipped_then_smaller_item_keeps_its_second() {
        // Carried from PR #4 peer review (rules/merge.md Section 6.3).
        // Winner: remote (100, 0xa0). Loser: local current, clamped 100 -> 99. Limits: 2 items, 60 bytes.
        //   second 99: 0x90 (40) placed, used = 40; loser 0x50 is displaced to 98
        //   second 98: 0x70 (30) skipped, then loser 0x50 (50) skipped
        //   second 97: 0x60 (20) fits exactly (60) and keeps its own second; item cap reached
        let sides = EntrySides::Both {
            local: SideEntry {
                current: rev(100, 0x50, 50),
                history: vec![
                    rev(99, 0x90, 40),
                    rev(98, 0x70, 30),
                    rev(97, 0x60, 20),
                    rev(90, 0x10, 0),
                ],
            },
            remote: SideEntry {
                current: rev(100, 0xa0, 10),
                history: vec![],
            },
        };
        let limits = HistoryLimits {
            history_max_items: HistoryLimit::Finite(2),
            history_max_size: HistoryLimit::Finite(60),
        };
        let out = merge_live_entry(id_with_byte(1), &sides, limits).unwrap();
        assert_eq!(
            out.entry.current.source,
            RevisionSource::Current { side: Side::Remote }
        );
        let history: Vec<_> = out
            .entry
            .history
            .iter()
            .map(|h| (h.time.get(), h.digest))
            .collect();
        assert_eq!(
            history,
            vec![(97, digest_with_byte(0x60)), (99, digest_with_byte(0x90))]
        );
        assert!(out.losing_edit_trimmed);
    }

    #[test]
    fn rule7_delete_vs_edit_and_same_second_tie() {
        let id = id_with_byte(0x11);

        // 1. Remote delete newer than local edit -> deleted, local_changed only, trimmed == 0
        let del_wins_local_live = MergeInput {
            limits_local: unlimited_limits(),
            limits_remote: unlimited_limits(),
            entries: vec![EntryInput {
                id,
                sides: EntrySides::LocalOnly(SideEntry {
                    current: rev(100, 0x10, 50),
                    history: vec![rev(90, 0x05, 50)],
                }),
            }],
            deleted_local: vec![],
            deleted_remote: vec![DeletedEntry {
                id,
                time: UnixSeconds::new(101).unwrap(),
            }],
        };
        let out = plan_merge(&del_wins_local_live).unwrap();
        assert_eq!(out.entries, Vec::new());
        assert_eq!(
            out.deleted,
            vec![DeletedEntry {
                id,
                time: UnixSeconds::new(101).unwrap(),
            }]
        );
        assert_eq!(out.changes, MergeChanges::LocalOnly);
        assert_eq!(out.losing_edits_trimmed, 0);

        // 2. Local delete newer than remote edit -> deleted, remote_changed only
        let del_wins_remote_live = MergeInput {
            limits_local: unlimited_limits(),
            limits_remote: unlimited_limits(),
            entries: vec![EntryInput {
                id,
                sides: EntrySides::RemoteOnly(SideEntry {
                    current: rev(100, 0x10, 50),
                    history: vec![],
                }),
            }],
            deleted_local: vec![DeletedEntry {
                id,
                time: UnixSeconds::new(101).unwrap(),
            }],
            deleted_remote: vec![],
        };
        let out = plan_merge(&del_wins_remote_live).unwrap();
        assert_eq!(out.entries, Vec::new());
        assert_eq!(
            out.deleted,
            vec![DeletedEntry {
                id,
                time: UnixSeconds::new(101).unwrap(),
            }]
        );
        assert_eq!(out.changes, MergeChanges::RemoteOnly);

        // 3. Same-second tie keeps live entry and drops tombstone
        let tie_remote_live = MergeInput {
            limits_local: unlimited_limits(),
            limits_remote: unlimited_limits(),
            entries: vec![EntryInput {
                id,
                sides: EntrySides::RemoteOnly(SideEntry {
                    current: rev(200, 0x20, 50),
                    history: vec![],
                }),
            }],
            deleted_local: vec![DeletedEntry {
                id,
                time: UnixSeconds::new(200).unwrap(),
            }],
            deleted_remote: vec![],
        };
        let out = plan_merge(&tie_remote_live).unwrap();
        assert_eq!(out.entries.len(), 1);
        assert_eq!(out.deleted, Vec::new());
        assert_eq!(out.changes, MergeChanges::LocalOnly);
        assert_eq!(
            out.entries[0].current.source,
            RevisionSource::Current { side: Side::Remote }
        );
    }

    #[test]
    fn rule7_delete_vs_delete_and_one_sided_tombstones() {
        let id = id_with_byte(0x11);

        // Equal timestamps settle with MergeChanges::Neither
        let equal_dels = MergeInput {
            limits_local: unlimited_limits(),
            limits_remote: unlimited_limits(),
            entries: vec![],
            deleted_local: vec![DeletedEntry {
                id,
                time: UnixSeconds::new(300).unwrap(),
            }],
            deleted_remote: vec![DeletedEntry {
                id,
                time: UnixSeconds::new(300).unwrap(),
            }],
        };
        let out = plan_merge(&equal_dels).unwrap();
        assert_eq!(out.changes, MergeChanges::Neither);
        assert_eq!(
            out.deleted,
            vec![DeletedEntry {
                id,
                time: UnixSeconds::new(300).unwrap(),
            }]
        );

        // Local > remote -> RemoteOnly changed
        let local_newer_del = MergeInput {
            limits_local: unlimited_limits(),
            limits_remote: unlimited_limits(),
            entries: vec![],
            deleted_local: vec![DeletedEntry {
                id,
                time: UnixSeconds::new(350).unwrap(),
            }],
            deleted_remote: vec![DeletedEntry {
                id,
                time: UnixSeconds::new(300).unwrap(),
            }],
        };
        let out = plan_merge(&local_newer_del).unwrap();
        assert_eq!(out.changes, MergeChanges::RemoteOnly);
        assert_eq!(out.deleted[0].time.get(), 350);

        // Remote > local -> LocalOnly changed
        let remote_newer_del = MergeInput {
            limits_local: unlimited_limits(),
            limits_remote: unlimited_limits(),
            entries: vec![],
            deleted_local: vec![DeletedEntry {
                id,
                time: UnixSeconds::new(300).unwrap(),
            }],
            deleted_remote: vec![DeletedEntry {
                id,
                time: UnixSeconds::new(350).unwrap(),
            }],
        };
        let out = plan_merge(&remote_newer_del).unwrap();
        assert_eq!(out.changes, MergeChanges::LocalOnly);
        assert_eq!(out.deleted[0].time.get(), 350);

        // One-sided tombstones propagate cleanly
        let local_only_del = MergeInput {
            limits_local: unlimited_limits(),
            limits_remote: unlimited_limits(),
            entries: vec![],
            deleted_local: vec![DeletedEntry {
                id,
                time: UnixSeconds::new(400).unwrap(),
            }],
            deleted_remote: vec![],
        };
        let out = plan_merge(&local_only_del).unwrap();
        assert_eq!(out.changes, MergeChanges::RemoteOnly);
        assert_eq!(out.deleted.len(), 1);

        let remote_only_del = MergeInput {
            limits_local: unlimited_limits(),
            limits_remote: unlimited_limits(),
            entries: vec![],
            deleted_local: vec![],
            deleted_remote: vec![DeletedEntry {
                id,
                time: UnixSeconds::new(400).unwrap(),
            }],
        };
        let out = plan_merge(&remote_only_del).unwrap();
        assert_eq!(out.changes, MergeChanges::LocalOnly);
        assert_eq!(out.deleted.len(), 1);
    }

    #[test]
    fn rule7_validation_rejects_duplicate_tombstones_and_same_side_contradictions() {
        let id = id_with_byte(0x22);
        let t100 = UnixSeconds::new(100).unwrap();
        let t200 = UnixSeconds::new(200).unwrap();

        let dup_local_del = MergeInput {
            limits_local: unlimited_limits(),
            limits_remote: unlimited_limits(),
            entries: vec![],
            deleted_local: vec![
                DeletedEntry { id, time: t100 },
                DeletedEntry { id, time: t200 },
            ],
            deleted_remote: vec![],
        };
        assert_eq!(
            plan_merge(&dup_local_del),
            Err(MergeError::DuplicateDeletedId)
        );

        let dup_remote_del = MergeInput {
            limits_local: unlimited_limits(),
            limits_remote: unlimited_limits(),
            entries: vec![],
            deleted_local: vec![],
            deleted_remote: vec![
                DeletedEntry { id, time: t100 },
                DeletedEntry { id, time: t200 },
            ],
        };
        assert_eq!(
            plan_merge(&dup_remote_del),
            Err(MergeError::DuplicateDeletedId)
        );

        let same_side_local = MergeInput {
            limits_local: unlimited_limits(),
            limits_remote: unlimited_limits(),
            entries: vec![EntryInput {
                id,
                sides: EntrySides::LocalOnly(SideEntry {
                    current: rev(100, 0x01, 50),
                    history: vec![],
                }),
            }],
            deleted_local: vec![DeletedEntry { id, time: t200 }],
            deleted_remote: vec![],
        };
        assert_eq!(
            plan_merge(&same_side_local),
            Err(MergeError::SameSideLiveAndDeleted)
        );

        let same_side_remote = MergeInput {
            limits_local: unlimited_limits(),
            limits_remote: unlimited_limits(),
            entries: vec![EntryInput {
                id,
                sides: EntrySides::RemoteOnly(SideEntry {
                    current: rev(100, 0x01, 50),
                    history: vec![],
                }),
            }],
            deleted_local: vec![],
            deleted_remote: vec![DeletedEntry { id, time: t200 }],
        };
        assert_eq!(
            plan_merge(&same_side_remote),
            Err(MergeError::SameSideLiveAndDeleted)
        );

        let both_live_with_remote_del = MergeInput {
            limits_local: unlimited_limits(),
            limits_remote: unlimited_limits(),
            entries: vec![EntryInput {
                id,
                sides: EntrySides::Both {
                    local: SideEntry {
                        current: rev(100, 0x01, 50),
                        history: vec![],
                    },
                    remote: SideEntry {
                        current: rev(100, 0x02, 50),
                        history: vec![],
                    },
                },
            }],
            deleted_local: vec![],
            deleted_remote: vec![DeletedEntry { id, time: t200 }],
        };
        assert_eq!(
            plan_merge(&both_live_with_remote_del),
            Err(MergeError::SameSideLiveAndDeleted)
        );
    }

    #[test]
    fn rule7_validates_digest_size_upfront_and_skips_clamping_when_deleted() {
        let id = id_with_byte(0x22);
        let t100 = UnixSeconds::new(100).unwrap();
        let t200 = UnixSeconds::new(200).unwrap();

        // Digest/size contradiction inside a live entry MUST still be rejected even when a
        // newer remote tombstone would otherwise delete the entry (Section 7 #10).
        let deleted_entry_with_bad_digest_size = MergeInput {
            limits_local: unlimited_limits(),
            limits_remote: unlimited_limits(),
            entries: vec![EntryInput {
                id,
                sides: EntrySides::LocalOnly(SideEntry {
                    current: rev(100, 0x55, 50),
                    history: vec![rev(90, 0x55, 60)],
                }),
            }],
            deleted_local: vec![],
            deleted_remote: vec![DeletedEntry { id, time: t200 }],
        };
        assert_eq!(
            plan_merge(&deleted_entry_with_bad_digest_size),
            Err(MergeError::InconsistentDigestSize)
        );

        // A live entry at MIN_TIME with colliding history that is beaten by a newer deletion
        // succeeds as deleted without invoking Section 6.3 clamping (Section 6.2 #2).
        let min_time_entry_beaten_by_delete = MergeInput {
            limits_local: unlimited_limits(),
            limits_remote: unlimited_limits(),
            entries: vec![EntryInput {
                id,
                sides: EntrySides::LocalOnly(SideEntry {
                    current: rev(MIN_TIME, 0x01, 50),
                    history: vec![rev(MIN_TIME, 0x02, 50)],
                }),
            }],
            deleted_local: vec![],
            deleted_remote: vec![DeletedEntry { id, time: t100 }],
        };
        let out = plan_merge(&min_time_entry_beaten_by_delete).unwrap();
        assert_eq!(out.entries, Vec::new());
        assert_eq!(out.deleted, vec![DeletedEntry { id, time: t100 }]);
    }

    #[test]
    fn json_deserialization_rejects_positional_arrays_missing_nullable_sides_and_unknown_fields() {
        let valid_id = "00112233445566778899aabbccddeeff";
        let valid_digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        // Positional arrays must be rejected on every input struct (PR #4 L1).
        let err = serde_json::from_str::<HistoryLimits>("[10, 6291456]").unwrap_err();
        assert!(err.to_string().contains("a JSON object"), "{err}");

        let rev_array = format!(r#"[100, "{valid_digest}", 50]"#);
        let err = serde_json::from_str::<InputRevision>(&rev_array).unwrap_err();
        assert!(err.to_string().contains("a JSON object"), "{err}");

        let side_array =
            format!(r#"[{{"time": 100, "digest": "{valid_digest}", "size": 50}}, []]"#);
        let err = serde_json::from_str::<SideEntry>(&side_array).unwrap_err();
        assert!(err.to_string().contains("a JSON object"), "{err}");

        let entry_array = format!(
            r#"["{valid_id}", {{"current": {{"time": 100, "digest": "{valid_digest}", "size": 50}}, "history": []}}, null]"#
        );
        let err = serde_json::from_str::<EntryInput>(&entry_array).unwrap_err();
        assert!(err.to_string().contains("a JSON object"), "{err}");

        let deleted_array = format!(r#"["{valid_id}", 100]"#);
        let err = serde_json::from_str::<DeletedEntry>(&deleted_array).unwrap_err();
        assert!(err.to_string().contains("a JSON object"), "{err}");

        let merge_array = r#"[{"history_max_items": 10, "history_max_size": -1}, {"history_max_items": 10, "history_max_size": -1}, [], [], []]"#;
        let err = serde_json::from_str::<MergeInput>(merge_array).unwrap_err();
        assert!(err.to_string().contains("a JSON object"), "{err}");

        // Omitted "local" or "remote" key must be rejected (must be explicit null).
        let missing_remote = format!(
            r#"{{"id": "{valid_id}", "local": {{"current": {{"time": 100, "digest": "{valid_digest}", "size": 50}}, "history": []}}}}"#
        );
        assert!(serde_json::from_str::<EntryInput>(&missing_remote).is_err());

        let missing_local = format!(
            r#"{{"id": "{valid_id}", "remote": {{"current": {{"time": 100, "digest": "{valid_digest}", "size": 50}}, "history": []}}}}"#
        );
        assert!(serde_json::from_str::<EntryInput>(&missing_local).is_err());

        // Both sides null must be rejected.
        let both_null = format!(r#"{{"id": "{valid_id}", "local": null, "remote": null}}"#);
        assert!(serde_json::from_str::<EntryInput>(&both_null).is_err());

        // Valid JSON MergeInput + MergeOutput serialization round-trip.
        let valid_json = format!(
            r#"{{
                "limits_local": {{"history_max_items": 10, "history_max_size": -1}},
                "limits_remote": {{"history_max_items": 10, "history_max_size": -1}},
                "entries": [{{
                    "id": "{valid_id}",
                    "local": {{"current": {{"time": 100, "digest": "{valid_digest}", "size": 50}}, "history": []}},
                    "remote": null
                }}],
                "deleted_local": [],
                "deleted_remote": [{{"id": "{valid_id}", "time": 200}}]
            }}"#
        );
        let parsed: MergeInput = serde_json::from_str(&valid_json).unwrap();
        let output = plan_merge(&parsed).unwrap();
        let serialized = serde_json::to_value(&output).unwrap();
        assert_eq!(serialized["local_changed"], true);
        assert_eq!(serialized["remote_changed"], false);
        assert_eq!(serialized["losing_edits_trimmed"], 0);
        assert_eq!(serialized["entries"], serde_json::json!([]));
        assert_eq!(
            serialized["deleted"],
            serde_json::json!([{"id": valid_id, "time": 200}])
        );
    }
}

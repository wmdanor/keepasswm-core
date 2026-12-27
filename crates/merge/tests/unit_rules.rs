#[cfg(test)]
mod tests {
    use keepasswm_core_merge::{
        Digest, EntryId, EntryInput, EntrySides, EntrySize, HistoryLimit, HistoryLimits,
        InputRevision, LiveMergeInput, MAX_TIME, MIN_TIME, MergeChanges, MergeError,
        RevisionSource, Side, SideChange, SideEntry, UnixSeconds, merge_live_entry,
        plan_live_merge,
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
            MergeError::MissingBothSides,
            MergeError::InconsistentDigestSize,
            MergeError::TimestampClampUnderflow,
            MergeError::HistorySlotsExhausted,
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
        let dup_input = LiveMergeInput {
            limits_local: unlimited_limits(),
            limits_remote: unlimited_limits(),
            entries: vec![entry.clone(), entry],
        };
        assert_eq!(
            plan_live_merge(&dup_input),
            Err(MergeError::DuplicateEntryId)
        );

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
        let input = LiveMergeInput {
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
        };

        let out = plan_live_merge(&input).unwrap();
        assert_eq!(
            out.entries.iter().map(|e| e.id).collect::<Vec<_>>(),
            vec![id_with_byte(0x01), id_with_byte(0x02), id_with_byte(0x03)]
        );
        assert_eq!(out.losing_edits_trimmed, 2);
        assert_eq!(out.changes, MergeChanges::Both);
        assert_eq!(
            out.entries[2].current.source,
            RevisionSource::Current { side: Side::Remote }
        );
    }

    #[test]
    fn local_only_entry_with_unsorted_history_is_unchanged_when_already_canonical() {
        let input = LiveMergeInput {
            limits_local: unlimited_limits(),
            limits_remote: unlimited_limits(),
            entries: vec![EntryInput {
                id: id_with_byte(0xaa),
                sides: EntrySides::LocalOnly(SideEntry {
                    current: rev(300, 0x03, 50),
                    history: vec![rev(200, 0x02, 50), rev(100, 0x01, 50)],
                }),
            }],
        };
        let out = plan_live_merge(&input).unwrap();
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
}

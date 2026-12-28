use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

use crate::error::MergeError;
use crate::types::{
    DeletedEntry, Digest, EntryId, EntrySides, EntrySize, HistoryLimits, InputRevision,
    MergeChanges, MergeInput, MergeOutput, MergedEntry, MergedEntryOutcome, OutputRevision,
    RevisionSource, Side, SideChange, SideEntry, UnixSeconds,
};

/// Deduplicated history candidate awaiting downward heap sweep placement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HistoryCandidate {
    source: RevisionSource,
    effective_time: UnixSeconds,
    digest: Digest,
    size: EntrySize,
}

/// Wrapper ordering candidates in a max-heap strictly by `digest` descending.
///
/// After Section 6.3 Step 3 deduplication, every candidate in the heap has a unique `digest`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HeapCandidate(HistoryCandidate);

impl Ord for HeapCandidate {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.digest.cmp(&other.0.digest)
    }
}

impl PartialOrd for HeapCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Cursor tracking the next free whole-second history timestamp during the downward sweep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SweepCursor {
    /// Free slot available at this timestamp (and downward).
    At(UnixSeconds),
    /// A history item was already placed at `MIN_TIME`, leaving no earlier slot.
    Exhausted,
}

/// Plan a full database sync merge across live entries and deletion tombstones
/// (`rules/merge.md` Rules 1–7, Sections 6.1–6.4 and 7).
///
/// # Errors
/// Returns [`MergeError`] when the input contains duplicate entry or tombstone IDs,
/// a same-side live-and-deleted contradiction, inconsistent sizes for the same digest
/// within an entry, or timestamps that underflow `MIN_TIME` during clamping or collision
/// resolution.
pub fn plan_merge(input: &MergeInput) -> Result<MergeOutput, MergeError> {
    let effective_limits =
        HistoryLimits::resolve_effective(input.limits_local, input.limits_remote);

    let mut entries_by_id: BTreeMap<EntryId, &EntrySides> = BTreeMap::new();
    for entry in &input.entries {
        validate_entry_digest_sizes(&entry.sides)?;
        if entries_by_id.insert(entry.id, &entry.sides).is_some() {
            return Err(MergeError::DuplicateEntryId);
        }
    }

    let deleted_local = index_deleted_side(&input.deleted_local, &entries_by_id, Side::Local)?;
    let deleted_remote = index_deleted_side(&input.deleted_remote, &entries_by_id, Side::Remote)?;

    let mut all_ids: BTreeSet<EntryId> = BTreeSet::new();
    all_ids.extend(entries_by_id.keys().copied());
    all_ids.extend(deleted_local.keys().copied());
    all_ids.extend(deleted_remote.keys().copied());

    let mut merged_entries = Vec::with_capacity(entries_by_id.len());
    let mut merged_deleted = Vec::new();
    let mut local_change = SideChange::Unchanged;
    let mut remote_change = SideChange::Unchanged;
    let mut losing_edits_trimmed: u64 = 0;

    for id in all_ids {
        if let Some(&sides) = entries_by_id.get(&id) {
            if let Some((live_side, del_time)) =
                resolve_deletion_beats_live(id, sides, &deleted_local, &deleted_remote)
            {
                merged_deleted.push(DeletedEntry { id, time: del_time });
                match live_side {
                    Side::Local => local_change = SideChange::Changed,
                    Side::Remote => remote_change = SideChange::Changed,
                }
            } else {
                let outcome = merge_live_entry(id, sides, effective_limits)?;
                if !side_matches_merged(sides.local(), &outcome.entry) {
                    local_change = SideChange::Changed;
                }
                if !side_matches_merged(sides.remote(), &outcome.entry) {
                    remote_change = SideChange::Changed;
                }
                if outcome.losing_edit_trimmed {
                    losing_edits_trimmed = losing_edits_trimmed.saturating_add(1);
                }
                merged_entries.push(outcome.entry);
            }
        } else {
            resolve_tombstone_only(
                id,
                deleted_local.get(&id).copied(),
                deleted_remote.get(&id).copied(),
                &mut merged_deleted,
                &mut local_change,
                &mut remote_change,
            );
        }
    }

    Ok(MergeOutput {
        effective_limits,
        entries: merged_entries,
        deleted: merged_deleted,
        changes: MergeChanges::from_sides(local_change, remote_change),
        losing_edits_trimmed,
    })
}

/// Section 7 #4 & #6: index one side's deletion tombstones, rejecting duplicate IDs on that side
/// and same-side live-and-deleted contradictions.
fn index_deleted_side(
    deleted: &[DeletedEntry],
    entries_by_id: &BTreeMap<EntryId, &EntrySides>,
    side: Side,
) -> Result<BTreeMap<EntryId, UnixSeconds>, MergeError> {
    let mut by_id: BTreeMap<EntryId, UnixSeconds> = BTreeMap::new();
    for item in deleted {
        if by_id.insert(item.id, item.time).is_some() {
            return Err(MergeError::DuplicateDeletedId);
        }
        let live_on_same_side = entries_by_id.get(&item.id).is_some_and(|sides| match side {
            Side::Local => sides.local().is_some(),
            Side::Remote => sides.remote().is_some(),
        });
        if live_on_same_side {
            return Err(MergeError::SameSideLiveAndDeleted);
        }
    }
    Ok(by_id)
}

/// Rule 7 (Section 6.2 #2): when an entry is live on one side and deleted on the other,
/// deletion wins strictly when `live.current.time < deletion_time`.
/// An edit at or after `deletion_time` (`>=`, including exact same-second tie) survives.
fn resolve_deletion_beats_live(
    id: EntryId,
    sides: &EntrySides,
    deleted_local: &BTreeMap<EntryId, UnixSeconds>,
    deleted_remote: &BTreeMap<EntryId, UnixSeconds>,
) -> Option<(Side, UnixSeconds)> {
    match sides {
        EntrySides::Both { .. } => None,
        EntrySides::LocalOnly(live) => deleted_remote
            .get(&id)
            .copied()
            .filter(|&del_time| live.current.time < del_time)
            .map(|del_time| (Side::Local, del_time)),
        EntrySides::RemoteOnly(live) => deleted_local
            .get(&id)
            .copied()
            .filter(|&del_time| live.current.time < del_time)
            .map(|del_time| (Side::Remote, del_time)),
    }
}

/// Rule 7 (Section 6.2 #4): merge tombstones for an ID not live on either side, keeping the
/// later deletion timestamp and updating side change flags.
fn resolve_tombstone_only(
    id: EntryId,
    local_del: Option<UnixSeconds>,
    remote_del: Option<UnixSeconds>,
    merged_deleted: &mut Vec<DeletedEntry>,
    local_change: &mut SideChange,
    remote_change: &mut SideChange,
) {
    match (local_del, remote_del) {
        (Some(local_time), Some(remote_time)) => {
            let time = local_time.max(remote_time);
            merged_deleted.push(DeletedEntry { id, time });
            if local_time != time {
                *local_change = SideChange::Changed;
            }
            if remote_time != time {
                *remote_change = SideChange::Changed;
            }
        }
        (Some(local_time), None) => {
            merged_deleted.push(DeletedEntry {
                id,
                time: local_time,
            });
            *remote_change = SideChange::Changed;
        }
        (None, Some(remote_time)) => {
            merged_deleted.push(DeletedEntry {
                id,
                time: remote_time,
            });
            *local_change = SideChange::Changed;
        }
        (None, None) => {}
    }
}

/// Section 6.3: merge one live entry's current revision and history under `effective_limits`.
///
/// # Errors
/// Returns [`MergeError::InconsistentDigestSize`] if two revisions of the entry share a digest
/// with different sizes, [`MergeError::TimestampClampUnderflow`] if clamping at `MIN_TIME` is
/// required when `history_max_items != 0`, or [`MergeError::HistorySlotsExhausted`] if placing
/// a fitting history item runs out of free seconds at `MIN_TIME`.
pub fn merge_live_entry(
    id: EntryId,
    sides: &EntrySides,
    effective_limits: HistoryLimits,
) -> Result<MergedEntryOutcome, MergeError> {
    validate_entry_digest_sizes(sides)?;

    let (winner, loser) = select_winner_and_loser(sides);

    // Section 6.3 Step 2: fast path for history_max_items == 0 returns before clamping.
    if effective_limits.history_max_items.is_zero() {
        return Ok(MergedEntryOutcome {
            entry: MergedEntry {
                id,
                current: winner,
                history: Vec::new(),
            },
            losing_edit_trimmed: loser.is_some(),
        });
    }

    let buckets = collect_and_deduplicate_candidates(sides, loser, winner.time)?;
    let history = sweep_history_candidates(buckets, effective_limits)?;

    // Section 6.3 Step 5: losing_edits_trimmed counter.
    let losing_edit_trimmed =
        loser.is_some_and(|(_, rev)| !history.iter().any(|item| item.digest == rev.digest));

    Ok(MergedEntryOutcome {
        entry: MergedEntry {
            id,
            current: winner,
            history,
        },
        losing_edit_trimmed,
    })
}

/// Section 7 #10: reject any digest/size contradiction within an entry's revisions.
fn validate_entry_digest_sizes(sides: &EntrySides) -> Result<(), MergeError> {
    let mut seen: BTreeMap<Digest, EntrySize> = BTreeMap::new();
    for side_entry in [sides.local(), sides.remote()].into_iter().flatten() {
        for rev in std::iter::once(&side_entry.current).chain(side_entry.history.iter()) {
            if let Some(&prev_size) = seen.get(&rev.digest) {
                if prev_size != rev.size {
                    return Err(MergeError::InconsistentDigestSize);
                }
            } else {
                seen.insert(rev.digest, rev.size);
            }
        }
    }
    Ok(())
}

/// Section 6.3 Step 1 (Rules 1, 2, 3): select the winning current revision and optional
/// distinct losing current revision.
fn select_winner_and_loser(
    sides: &EntrySides,
) -> (OutputRevision, Option<(RevisionSource, InputRevision)>) {
    match sides {
        EntrySides::Both { local, remote } => {
            let local_key = (local.current.time, local.current.digest);
            let remote_key = (remote.current.time, remote.current.digest);
            match local_key.cmp(&remote_key) {
                Ordering::Greater | Ordering::Equal => {
                    let winner = output_from_input(
                        RevisionSource::Current { side: Side::Local },
                        local.current,
                    );
                    let loser = (remote.current.digest != local.current.digest).then_some((
                        RevisionSource::Current { side: Side::Remote },
                        remote.current,
                    ));
                    (winner, loser)
                }
                Ordering::Less => {
                    let winner = output_from_input(
                        RevisionSource::Current { side: Side::Remote },
                        remote.current,
                    );
                    let loser = (local.current.digest != remote.current.digest)
                        .then_some((RevisionSource::Current { side: Side::Local }, local.current));
                    (winner, loser)
                }
            }
        }
        EntrySides::LocalOnly(local) => (
            output_from_input(RevisionSource::Current { side: Side::Local }, local.current),
            None,
        ),
        EntrySides::RemoteOnly(remote) => (
            output_from_input(
                RevisionSource::Current { side: Side::Remote },
                remote.current,
            ),
            None,
        ),
    }
}

/// Section 6.3 Step 3 (Rules 3, 4, 5): build candidate pool, clamp timestamps strictly below
/// `winner_time`, deduplicate by digest keeping the highest priority representative, and bucket
/// by `effective_time`.
fn collect_and_deduplicate_candidates(
    sides: &EntrySides,
    loser: Option<(RevisionSource, InputRevision)>,
    winner_time: UnixSeconds,
) -> Result<BTreeMap<UnixSeconds, Vec<HistoryCandidate>>, MergeError> {
    let mut by_digest: BTreeMap<Digest, HistoryCandidate> = BTreeMap::new();

    if let Some(local) = sides.local() {
        for (index, &rev) in local.history.iter().enumerate() {
            let source = RevisionSource::History {
                side: Side::Local,
                index,
            };
            insert_clamped_candidate(&mut by_digest, source, rev, winner_time)?;
        }
    }

    if let Some(remote) = sides.remote() {
        for (index, &rev) in remote.history.iter().enumerate() {
            let source = RevisionSource::History {
                side: Side::Remote,
                index,
            };
            insert_clamped_candidate(&mut by_digest, source, rev, winner_time)?;
        }
    }

    if let Some((source, rev)) = loser {
        insert_clamped_candidate(&mut by_digest, source, rev, winner_time)?;
    }

    let mut buckets: BTreeMap<UnixSeconds, Vec<HistoryCandidate>> = BTreeMap::new();
    for cand in by_digest.into_values() {
        buckets.entry(cand.effective_time).or_default().push(cand);
    }
    Ok(buckets)
}

fn insert_clamped_candidate(
    by_digest: &mut BTreeMap<Digest, HistoryCandidate>,
    source: RevisionSource,
    rev: InputRevision,
    winner_time: UnixSeconds,
) -> Result<(), MergeError> {
    let effective_time = if rev.time >= winner_time {
        winner_time
            .checked_prev()
            .ok_or(MergeError::TimestampClampUnderflow)?
    } else {
        rev.time
    };

    let candidate = HistoryCandidate {
        source,
        effective_time,
        digest: rev.digest,
        size: rev.size,
    };

    by_digest
        .entry(rev.digest)
        .and_modify(|existing| {
            *existing = std::cmp::max_by_key(*existing, candidate, |c| {
                (c.effective_time, Reverse(c.source.tie_break_key()))
            });
        })
        .or_insert(candidate);
    Ok(())
}

/// Section 6.3 Step 4 (Rules 5 & 6): downward max-digest heap sweep with greedy-skip
/// `history_max_size` enforcement, returning history sorted ascending by timestamp.
fn sweep_history_candidates(
    buckets: BTreeMap<UnixSeconds, Vec<HistoryCandidate>>,
    effective_limits: HistoryLimits,
) -> Result<Vec<OutputRevision>, MergeError> {
    let mut descending = buckets.into_iter().rev().peekable();
    let Some((first_time, _)) = descending.peek() else {
        return Ok(Vec::new());
    };
    let mut cursor = SweepCursor::At(*first_time);
    let mut heap: BinaryHeap<HeapCandidate> = BinaryHeap::new();
    let mut kept: Vec<OutputRevision> = Vec::new();
    let mut used_size: u128 = 0;

    while effective_limits.history_max_items.allows_len(kept.len()) {
        if let SweepCursor::At(mut cur) = cursor {
            if heap.is_empty() {
                let Some((next_time, _)) = descending.peek() else {
                    break;
                };
                cur = *next_time;
                cursor = SweepCursor::At(cur);
            }
            while descending
                .peek()
                .is_some_and(|(bucket_time, _)| *bucket_time >= cur)
            {
                if let Some((_, cands)) = descending.next() {
                    heap.extend(cands.into_iter().map(HeapCandidate));
                }
            }
        }

        let Some(HeapCandidate(cand)) = heap.pop() else {
            break;
        };

        let next_used = used_size.saturating_add(u128::from(cand.size.get()));
        if !effective_limits
            .history_max_size
            .allows_total_size(next_used)
        {
            continue;
        }

        let assigned_time = match cursor {
            SweepCursor::At(t) => t,
            SweepCursor::Exhausted => return Err(MergeError::HistorySlotsExhausted),
        };

        kept.push(OutputRevision {
            source: cand.source,
            time: assigned_time,
            digest: cand.digest,
            size: cand.size,
        });
        used_size = next_used;
        cursor = assigned_time
            .checked_prev()
            .map_or(SweepCursor::Exhausted, SweepCursor::At);
    }

    kept.reverse();
    Ok(kept)
}

/// Section 6.4: check whether one side's input live entry already matches the merged entry.
fn side_matches_merged(side: Option<&SideEntry>, merged: &MergedEntry) -> bool {
    let Some(side_entry) = side else {
        return false;
    };
    if side_entry.current.time != merged.current.time
        || side_entry.current.digest != merged.current.digest
    {
        return false;
    }
    let mut side_pairs: Vec<(UnixSeconds, Digest)> = side_entry
        .history
        .iter()
        .map(|rev| (rev.time, rev.digest))
        .collect();
    side_pairs.sort_unstable();
    let merged_pairs: Vec<(UnixSeconds, Digest)> = merged
        .history
        .iter()
        .map(|rev| (rev.time, rev.digest))
        .collect();
    side_pairs == merged_pairs
}

const fn output_from_input(source: RevisionSource, rev: InputRevision) -> OutputRevision {
    OutputRevision {
        source,
        time: rev.time,
        digest: rev.digest,
        size: rev.size,
    }
}

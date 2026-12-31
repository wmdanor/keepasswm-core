use std::fmt::{self, Write as _};
use std::marker::PhantomData;

use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::ser::{self, Serializer};
use serde::{Deserialize, Serialize};

use crate::error::MergeError;

/// Minimum valid KDBX4 UTC Unix timestamp (`0001-01-01T00:00:00Z`).
pub const MIN_TIME: i64 = -62_135_596_800;

/// Maximum valid KDBX4 UTC Unix timestamp (`9999-12-31T23:59:59Z`).
pub const MAX_TIME: i64 = 253_402_300_799;

/// Canonical 16-byte KDBX entry UUID (`[0-9a-f]{32}` on the wire).
///
/// Unsigned byte lexicographical order matches canonical lowercase ASCII hex order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntryId([u8; 16]);

impl EntryId {
    /// Construct an [`EntryId`] from 16 raw RFC 4122 UUID bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Parse a canonical 32-character lowercase ASCII hexadecimal entry UUID.
    ///
    /// # Errors
    /// Returns [`MergeError::InvalidEntryId`] if `raw` does not match `^[0-9a-f]{32}$`.
    pub fn parse_hex(raw: &str) -> Result<Self, MergeError> {
        parse_lowercase_hex::<16>(raw)
            .map(Self)
            .ok_or(MergeError::InvalidEntryId)
    }

    /// Return the underlying 16 raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Encode as a 32-character lowercase ASCII hexadecimal string.
    #[must_use]
    pub fn to_hex_string(self) -> String {
        format_lowercase_hex(&self.0)
    }
}

impl Serialize for EntryId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_hex_string())
    }
}

impl<'de> Deserialize<'de> for EntryId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse_hex(&raw).map_err(|_| de::Error::custom("expected 32 lowercase hex characters"))
    }
}

/// Canonical 32-byte `kpwm-entry-digest-v1` SHA-256 revision fingerprint (`[0-9a-f]{64}`).
///
/// Unsigned byte lexicographical order (`0x00 < ... < 0xff`) matches canonical lowercase
/// ASCII hex order (`'0'..'9' < 'a'..'f'`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest([u8; 32]);

impl Digest {
    /// Construct a [`Digest`] from 32 raw SHA-256 bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Parse a canonical 64-character lowercase ASCII hexadecimal SHA-256 digest.
    ///
    /// # Errors
    /// Returns [`MergeError::InvalidDigest`] if `raw` does not match `^[0-9a-f]{64}$`.
    pub fn parse_hex(raw: &str) -> Result<Self, MergeError> {
        parse_lowercase_hex::<32>(raw)
            .map(Self)
            .ok_or(MergeError::InvalidDigest)
    }

    /// Return the underlying 32 raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encode as a 64-character lowercase ASCII hexadecimal string.
    #[must_use]
    pub fn to_hex_string(self) -> String {
        format_lowercase_hex(&self.0)
    }
}

impl Serialize for Digest {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_hex_string())
    }
}

impl<'de> Deserialize<'de> for Digest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse_hex(&raw).map_err(|_| de::Error::custom("expected 64 lowercase hex characters"))
    }
}

/// Whole UTC Unix epoch seconds constrained to `[MIN_TIME, MAX_TIME]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnixSeconds(i64);

impl UnixSeconds {
    /// Validate and construct a [`UnixSeconds`] timestamp.
    ///
    /// # Errors
    /// Returns [`MergeError::TimeOutOfRange`] when `seconds` is outside `[MIN_TIME, MAX_TIME]`.
    pub const fn new(seconds: i64) -> Result<Self, MergeError> {
        if seconds < MIN_TIME || seconds > MAX_TIME {
            Err(MergeError::TimeOutOfRange)
        } else {
            Ok(Self(seconds))
        }
    }

    /// Return the underlying signed whole UTC seconds.
    #[must_use]
    pub const fn get(self) -> i64 {
        self.0
    }

    /// Return the immediately preceding valid second, or `None` if already at [`MIN_TIME`].
    #[must_use]
    pub const fn checked_prev(self) -> Option<Self> {
        if self.0 <= MIN_TIME {
            None
        } else {
            match self.0.checked_sub(1) {
                Some(prev) => Some(Self(prev)),
                None => None,
            }
        }
    }
}

impl Serialize for UnixSeconds {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_i64(self.0)
    }
}

impl<'de> Deserialize<'de> for UnixSeconds {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = i64::deserialize(deserializer)?;
        Self::new(raw).map_err(|_| de::Error::custom("timestamp outside valid KDBX4 range"))
    }
}

/// Canonical `kpwm-entry-size-v1` byte size of a single entry revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EntrySize(u64);

impl EntrySize {
    /// Construct an [`EntrySize`] from a non-negative byte count.
    #[must_use]
    pub const fn new(bytes: u64) -> Self {
        Self(bytes)
    }

    /// Return the underlying byte count.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// A database history cap (`-1` for unlimited, or a finite non-negative cap).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryLimit {
    /// No cap (`-1` on the wire).
    Unlimited,
    /// Non-negative finite cap (`0..=i64::MAX` on the wire).
    Finite(u64),
}

impl HistoryLimit {
    /// Parse a wire `i64` limit (`-1` = unlimited, `>= 0` = finite cap).
    ///
    /// # Errors
    /// Returns [`MergeError::InvalidHistoryLimit`] when `raw < -1`.
    pub fn from_raw(raw: i64) -> Result<Self, MergeError> {
        if raw == -1 {
            Ok(Self::Unlimited)
        } else if let Ok(cap) = u64::try_from(raw) {
            Ok(Self::Finite(cap))
        } else {
            Err(MergeError::InvalidHistoryLimit)
        }
    }

    /// Section 6.1: return the more generous of two history limits.
    ///
    /// Unlimited beats any finite cap; otherwise the larger finite cap wins.
    #[must_use]
    pub fn more_generous(self, other: Self) -> Self {
        match (self, other) {
            (Self::Unlimited, Self::Unlimited | Self::Finite(_))
            | (Self::Finite(_), Self::Unlimited) => Self::Unlimited,
            (Self::Finite(a), Self::Finite(b)) => Self::Finite(a.max(b)),
        }
    }

    /// Returns `true` when the limit is finite and equal to zero.
    #[must_use]
    pub const fn is_zero(self) -> bool {
        match self {
            Self::Unlimited => false,
            Self::Finite(cap) => cap == 0,
        }
    }

    /// Returns `true` if another history item may be placed given `current_len` already placed.
    #[must_use]
    pub fn allows_len(self, current_len: usize) -> bool {
        match self {
            Self::Unlimited => true,
            Self::Finite(cap) => u64::try_from(current_len).is_ok_and(|len| len < cap),
        }
    }

    /// Returns `true` if `total_bytes` fits within the byte size budget.
    #[must_use]
    pub fn allows_total_size(self, total_bytes: u128) -> bool {
        match self {
            Self::Unlimited => true,
            Self::Finite(cap) => total_bytes <= u128::from(cap),
        }
    }
}

impl Serialize for HistoryLimit {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match *self {
            Self::Unlimited => serializer.serialize_i64(-1),
            Self::Finite(cap) => {
                let raw = i64::try_from(cap)
                    .map_err(|_| ser::Error::custom("history limit exceeds i64::MAX"))?;
                serializer.serialize_i64(raw)
            }
        }
    }
}

impl<'de> Deserialize<'de> for HistoryLimit {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = i64::deserialize(deserializer)?;
        Self::from_raw(raw).map_err(|_| de::Error::custom("history limit must be -1 or >= 0"))
    }
}

/// Pair of database history retention caps (item count and total byte size).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct HistoryLimits {
    /// Maximum number of history revisions kept per entry.
    pub history_max_items: HistoryLimit,
    /// Maximum total `kpwm-entry-size-v1` bytes kept across an entry's history.
    pub history_max_size: HistoryLimit,
}

impl<'de> Deserialize<'de> for HistoryLimits {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            history_max_items: HistoryLimit,
            history_max_size: HistoryLimit,
        }

        let raw: Raw = deserialize_object_only(deserializer)?;
        Ok(Self {
            history_max_items: raw.history_max_items,
            history_max_size: raw.history_max_size,
        })
    }
}

impl HistoryLimits {
    /// Section 6.1: resolve effective limits independently as the more generous of each pair.
    #[must_use]
    pub fn resolve_effective(local: Self, remote: Self) -> Self {
        Self {
            history_max_items: local
                .history_max_items
                .more_generous(remote.history_max_items),
            history_max_size: local
                .history_max_size
                .more_generous(remote.history_max_size),
        }
    }
}

/// Which database copy supplied a revision (`local` sorts before `remote`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Side {
    /// The local database copy.
    Local,
    /// The remote database copy.
    Remote,
}

/// Internal rank ordering `"current"` before `"history"` for Section 6.3 Step 3 tie-breaking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum SourceKindRank {
    Current,
    History,
}

/// Reference pointing back to the input revision that produced an output revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RevisionSource {
    /// The `current` revision on `side`.
    Current {
        /// Which side supplied the revision.
        side: Side,
    },
    /// The 0-based `index`-th item in `side`'s `history` list.
    History {
        /// Which side supplied the revision.
        side: Side,
        /// Zero-based index into that side's input `history` array.
        index: usize,
    },
}

impl RevisionSource {
    /// Section 6.3 Step 3 representative tie-break key (smaller sorts higher priority):
    /// `side` (`local` before `remote`), then `kind` (`current` before `history`),
    /// then lowest `history` `index`.
    #[must_use]
    pub(crate) const fn tie_break_key(self) -> (Side, SourceKindRank, usize) {
        match self {
            Self::Current { side } => (side, SourceKindRank::Current, 0),
            Self::History { side, index } => (side, SourceKindRank::History, index),
        }
    }
}

/// Metadata for one input revision (never contains entry secrets).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct InputRevision {
    /// Whole UTC Unix modification time.
    pub time: UnixSeconds,
    /// Canonical `kpwm-entry-digest-v1` fingerprint.
    pub digest: Digest,
    /// Canonical `kpwm-entry-size-v1` byte size.
    pub size: EntrySize,
}

impl<'de> Deserialize<'de> for InputRevision {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            time: UnixSeconds,
            digest: Digest,
            size: EntrySize,
        }

        let raw: Raw = deserialize_object_only(deserializer)?;
        Ok(Self {
            time: raw.time,
            digest: raw.digest,
            size: raw.size,
        })
    }
}

/// One side's live representation of an entry (`current` plus `history`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SideEntry {
    /// Active current revision on this side.
    pub current: InputRevision,
    /// Historical revisions on this side (arbitrary input order).
    pub history: Vec<InputRevision>,
}

impl<'de> Deserialize<'de> for SideEntry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            current: InputRevision,
            history: Vec<InputRevision>,
        }

        let raw: Raw = deserialize_object_only(deserializer)?;
        Ok(Self {
            current: raw.current,
            history: raw.history,
        })
    }
}

/// Presence of an entry across the local and remote sides (at least one side is present).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntrySides {
    /// Entry is live on both sides.
    Both {
        /// Local side's entry revisions.
        local: SideEntry,
        /// Remote side's entry revisions.
        remote: SideEntry,
    },
    /// Entry is live on the local side only.
    LocalOnly(SideEntry),
    /// Entry is live on the remote side only.
    RemoteOnly(SideEntry),
}

impl EntrySides {
    /// Construct [`EntrySides`] from optional local and remote entries.
    ///
    /// # Errors
    /// Returns [`MergeError::MissingBothSides`] if both sides are `None`.
    pub fn from_options(
        local: Option<SideEntry>,
        remote: Option<SideEntry>,
    ) -> Result<Self, MergeError> {
        match (local, remote) {
            (Some(local), Some(remote)) => Ok(Self::Both { local, remote }),
            (Some(local), None) => Ok(Self::LocalOnly(local)),
            (None, Some(remote)) => Ok(Self::RemoteOnly(remote)),
            (None, None) => Err(MergeError::MissingBothSides),
        }
    }

    /// Borrow the local side entry if present.
    #[must_use]
    pub const fn local(&self) -> Option<&SideEntry> {
        match self {
            Self::Both { local, .. } | Self::LocalOnly(local) => Some(local),
            Self::RemoteOnly(_) => None,
        }
    }

    /// Borrow the remote side entry if present.
    #[must_use]
    pub const fn remote(&self) -> Option<&SideEntry> {
        match self {
            Self::Both { remote, .. } | Self::RemoteOnly(remote) => Some(remote),
            Self::LocalOnly(_) => None,
        }
    }
}

/// One live entry pair/singleton in a merge input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryInput {
    /// Canonical entry UUID.
    pub id: EntryId,
    /// Present side(s) for this entry.
    pub sides: EntrySides,
}

impl<'de> Deserialize<'de> for EntryInput {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            id: EntryId,
            #[serde(default, deserialize_with = "deserialize_present_nullable")]
            local: NullableField<SideEntry>,
            #[serde(default, deserialize_with = "deserialize_present_nullable")]
            remote: NullableField<SideEntry>,
        }

        let raw: Raw = deserialize_object_only(deserializer)?;
        let local = raw.local.into_present("local")?;
        let remote = raw.remote.into_present("remote")?;
        let sides = EntrySides::from_options(local, remote)
            .map_err(|_| de::Error::custom("entry must have at least one non-null side"))?;
        Ok(Self { id: raw.id, sides })
    }
}

/// One entry deletion tombstone (`id` and whole-second UTC deletion timestamp).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DeletedEntry {
    /// Canonical entry UUID.
    pub id: EntryId,
    /// Whole UTC Unix timestamp when the entry was deleted.
    pub time: UnixSeconds,
}

impl<'de> Deserialize<'de> for DeletedEntry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            id: EntryId,
            time: UnixSeconds,
        }

        let raw: Raw = deserialize_object_only(deserializer)?;
        Ok(Self {
            id: raw.id,
            time: raw.time,
        })
    }
}

/// Full input to the `merge.plan` (rules v1) merge planner, including deletion tombstones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeInput {
    /// History limits configured on the local database.
    pub limits_local: HistoryLimits,
    /// History limits configured on the remote database.
    pub limits_remote: HistoryLimits,
    /// Live entries from local and/or remote databases.
    pub entries: Vec<EntryInput>,
    /// Deletion tombstones present on the local database.
    pub deleted_local: Vec<DeletedEntry>,
    /// Deletion tombstones present on the remote database.
    pub deleted_remote: Vec<DeletedEntry>,
}

impl<'de> Deserialize<'de> for MergeInput {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            limits_local: HistoryLimits,
            limits_remote: HistoryLimits,
            entries: Vec<EntryInput>,
            deleted_local: Vec<DeletedEntry>,
            deleted_remote: Vec<DeletedEntry>,
        }

        let raw: Raw = deserialize_object_only(deserializer)?;
        Ok(Self {
            limits_local: raw.limits_local,
            limits_remote: raw.limits_remote,
            entries: raw.entries,
            deleted_local: raw.deleted_local,
            deleted_remote: raw.deleted_remote,
        })
    }
}

/// One revision emitted in a merged entry plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputRevision {
    /// Reference to the input revision that supplied this content.
    pub source: RevisionSource,
    /// Final assigned UTC Unix timestamp (may be shifted downward for history items).
    pub time: UnixSeconds,
    /// Canonical `kpwm-entry-digest-v1` fingerprint.
    pub digest: Digest,
    /// Canonical `kpwm-entry-size-v1` byte size.
    pub size: EntrySize,
}

/// Merged result for a single live entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergedEntry {
    /// Canonical entry UUID.
    pub id: EntryId,
    /// Winning current revision.
    pub current: OutputRevision,
    /// Deduplicated, timestamp-resolved, limit-pruned history sorted ascending by `time`.
    pub history: Vec<OutputRevision>,
}

/// Outcome for merging one live entry (entry plan + whether a distinct losing edit was trimmed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergedEntryOutcome {
    /// Merged entry revisions.
    pub entry: MergedEntry,
    /// Whether a distinct losing `current` revision was dropped by history limits.
    pub losing_edit_trimmed: bool,
}

/// Whether one side's entry or tombstone state changed during a merge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SideChange {
    /// The side already matched the merged result.
    Unchanged,
    /// The side differs from the merged result and must be updated.
    Changed,
}

/// Summary of which sides changed during a merge (avoids raw boolean pairs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeChanges {
    /// Neither side changed (already settled).
    Neither,
    /// Only the local side changed.
    LocalOnly,
    /// Only the remote side changed.
    RemoteOnly,
    /// Both sides changed.
    Both,
}

impl MergeChanges {
    /// Construct from per-side change states.
    #[must_use]
    pub const fn from_sides(local: SideChange, remote: SideChange) -> Self {
        match (local, remote) {
            (SideChange::Unchanged, SideChange::Unchanged) => Self::Neither,
            (SideChange::Changed, SideChange::Unchanged) => Self::LocalOnly,
            (SideChange::Unchanged, SideChange::Changed) => Self::RemoteOnly,
            (SideChange::Changed, SideChange::Changed) => Self::Both,
        }
    }

    /// Returns `true` when the local side changed.
    #[must_use]
    pub const fn local_changed(self) -> bool {
        match self {
            Self::LocalOnly | Self::Both => true,
            Self::Neither | Self::RemoteOnly => false,
        }
    }

    /// Returns `true` when the remote side changed.
    #[must_use]
    pub const fn remote_changed(self) -> bool {
        match self {
            Self::RemoteOnly | Self::Both => true,
            Self::Neither | Self::LocalOnly => false,
        }
    }
}

/// Full output of the `merge.plan` (rules v1) merge planner, including surviving tombstones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeOutput {
    /// Resolved more-generous limits that hosts must adopt.
    pub effective_limits: HistoryLimits,
    /// Merged live entries sorted ascending by [`EntryId`].
    pub entries: Vec<MergedEntry>,
    /// Surviving deletion tombstones sorted ascending by [`EntryId`].
    pub deleted: Vec<DeletedEntry>,
    /// Which sides changed relative to their input revisions and tombstones.
    pub changes: MergeChanges,
    /// Count of entries where a distinct losing current edit was dropped by history limits.
    pub losing_edits_trimmed: u64,
}

impl Serialize for MergeOutput {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        #[derive(Serialize)]
        struct WireMergeOutput<'a> {
            effective_limits: HistoryLimits,
            entries: &'a [MergedEntry],
            deleted: &'a [DeletedEntry],
            local_changed: bool,
            remote_changed: bool,
            losing_edits_trimmed: u64,
        }

        let wire = WireMergeOutput {
            effective_limits: self.effective_limits,
            entries: &self.entries,
            deleted: &self.deleted,
            local_changed: self.changes.local_changed(),
            remote_changed: self.changes.remote_changed(),
            losing_edits_trimmed: self.losing_edits_trimmed,
        };
        wire.serialize(serializer)
    }
}

/// Three-state representation distinguishing an omitted JSON key from explicit `null` or a value.
#[derive(Default)]
pub(crate) enum NullableField<T> {
    #[default]
    Missing,
    Null,
    Value(T),
}

impl<T> NullableField<T> {
    pub(crate) fn into_present<E: de::Error>(
        self,
        field_name: &'static str,
    ) -> Result<Option<T>, E> {
        match self {
            Self::Missing => Err(E::missing_field(field_name)),
            Self::Null => Ok(None),
            Self::Value(value) => Ok(Some(value)),
        }
    }
}

/// Deserialize an explicitly present nullable field (`null` -> `Null`, value -> `Value(v)`).
/// Paired with `#[serde(default)]`, an omitted JSON key stays `Missing` and is rejected.
pub(crate) fn deserialize_present_nullable<'de, D, T>(
    deserializer: D,
) -> Result<NullableField<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(match Option::<T>::deserialize(deserializer)? {
        Some(value) => NullableField::Value(value),
        None => NullableField::Null,
    })
}

/// Deserialize `T` strictly from a JSON object (`{...}`), rejecting serde's default positional
/// array (`[...]`) struct representation.
pub(crate) fn deserialize_object_only<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct ObjectOnlyVisitor<T>(PhantomData<T>);

    impl<'de, T> Visitor<'de> for ObjectOnlyVisitor<T>
    where
        T: Deserialize<'de>,
    {
        type Value = T;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a JSON object")
        }

        fn visit_map<A>(self, map: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            T::deserialize(de::value::MapAccessDeserializer::new(map))
        }
    }

    deserializer.deserialize_map(ObjectOnlyVisitor(PhantomData))
}

fn parse_lowercase_hex<const N: usize>(raw: &str) -> Option<[u8; N]> {
    let bytes = raw.as_bytes();
    let (pairs, remainder) = bytes.as_chunks::<2>();
    if pairs.len() != N || !remainder.is_empty() {
        return None;
    }
    if !bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0_u8; N];
    for (dst, pair) in out.iter_mut().zip(pairs) {
        let pair_str = std::str::from_utf8(pair).ok()?;
        *dst = u8::from_str_radix(pair_str, 16).ok()?;
    }
    Some(out)
}

fn format_lowercase_hex<const N: usize>(bytes: &[u8; N]) -> String {
    let mut out = String::with_capacity(N.saturating_mul(2));
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

impl fmt::Display for EntryId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex_string())
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex_string())
    }
}

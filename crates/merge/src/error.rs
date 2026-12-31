use std::fmt;

/// Errors returned by the merge engine and domain type constructors.
///
/// Per `rules/merge.md` Section 1, error messages never include caller-supplied
/// entry IDs, digests, or timestamps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeError {
    /// An entry identifier was not a 32-character lowercase ASCII hex string.
    InvalidEntryId,
    /// A revision digest was not a 64-character lowercase ASCII hex string.
    InvalidDigest,
    /// A timestamp was outside the valid KDBX4 range `[MIN_TIME, MAX_TIME]`.
    TimeOutOfRange,
    /// A history limit was smaller than `-1`.
    InvalidHistoryLimit,
    /// Two entries in the same input shared the same entry identifier.
    DuplicateEntryId,
    /// Two deletion tombstones on the same side shared the same entry identifier.
    DuplicateDeletedId,
    /// An entry appeared as both live and deleted on the same side.
    SameSideLiveAndDeleted,
    /// An entry had neither a local nor a remote live revision.
    MissingBothSides,
    /// Two revisions of the same entry had identical digests with different sizes.
    InconsistentDigestSize,
    /// Clamping a history candidate to `winner.time - 1` underflowed `MIN_TIME`.
    TimestampClampUnderflow,
    /// Placing a fitting history candidate ran out of free whole-second slots at `MIN_TIME`.
    HistorySlotsExhausted,
    /// A group hierarchy contained a self-parent, dangling parent, cycle, or root mismatch.
    InvalidGroupTree,
}

impl fmt::Display for MergeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidEntryId => "invalid entry id format",
            Self::InvalidDigest => "invalid revision digest format",
            Self::TimeOutOfRange => "timestamp outside allowed range",
            Self::InvalidHistoryLimit => "history limit below -1",
            Self::DuplicateEntryId => "duplicate entry id in input",
            Self::DuplicateDeletedId => "duplicate deleted entry id on same side",
            Self::SameSideLiveAndDeleted => "entry is both live and deleted on the same side",
            Self::MissingBothSides => "entry has neither local nor remote side",
            Self::InconsistentDigestSize => "conflicting sizes for identical digest",
            Self::TimestampClampUnderflow => "history timestamp clamp underflowed MIN_TIME",
            Self::HistorySlotsExhausted => "no free history timestamp slot at or above MIN_TIME",
            Self::InvalidGroupTree => "invalid group tree structure",
        };
        f.write_str(message)
    }
}

impl std::error::Error for MergeError {}

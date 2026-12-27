#![forbid(unsafe_code)]

//! Pure, deterministic winner-and-history merge engine (`rules/merge.md`, rules version 1).
//!
//! This crate performs no I/O, networking, clock reads, randomness, logging, or global state
//! mutation, and never handles entry secrets.

mod engine;
mod error;
mod types;

pub use crate::engine::{merge_live_entry, plan_live_merge};
pub use crate::error::MergeError;
pub use crate::types::{
    Digest, EntryId, EntryInput, EntrySides, EntrySize, HistoryLimit, HistoryLimits, InputRevision,
    LiveMergeInput, LiveMergeOutput, MAX_TIME, MIN_TIME, MergeChanges, MergedEntry,
    MergedEntryOutcome, OutputRevision, RevisionSource, Side, SideChange, SideEntry, UnixSeconds,
};

#![forbid(unsafe_code)]

//! Pure, deterministic database sync merge engine (`rules/merge.md`, rules version 1).
//!
//! This crate performs no I/O, networking, clock reads, randomness, logging, or global state
//! mutation, and never handles entry secrets.

mod engine;
mod error;
mod metadata;
mod types;

pub use crate::engine::{merge_live_entry, plan_merge};
pub use crate::error::MergeError;
pub use crate::metadata::{
    CustomDataEntryInput, CustomDataMergeInput, CustomDataMergeOutput, CustomIconInput,
    CustomIconsMergeInput, CustomIconsMergeOutput, DeletedCustomData, GroupInput, GroupsMergeInput,
    GroupsMergeOutput, MasterKeyInput, MasterKeyOutput, MasterKeySelection, MergedCustomDataItem,
    MergedCustomIcon, MergedGroup, MetadataMergeInput, MetadataMergeOutput, MetadataSides,
    ScalarFieldInput, ScalarFieldOutput, ScalarFieldSide, SideCustomData, SideCustomIcon,
    SideGroup, VaultScalarFieldsInput, VaultScalarFieldsOutput, plan_metadata_merge,
};
pub use crate::types::{
    DeletedEntry, Digest, EntryId, EntryInput, EntrySides, EntrySize, HistoryLimit, HistoryLimits,
    InputRevision, MAX_TIME, MIN_TIME, MergeChanges, MergeInput, MergeOutput, MergedEntry,
    MergedEntryOutcome, OutputRevision, RevisionSource, Side, SideChange, SideEntry, UnixSeconds,
};

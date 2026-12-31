//! Pure, deterministic vault metadata, deletion-tombstone, folder, custom-icon, and master-key
//! merge planner (`rules/merge-metadata.md`, rules version 1).
//!
//! Zero secrets cross this boundary: callers pass only non-secret SHA-256 digests, UUIDs,
//! booleans, and UTC whole-second timestamps.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use serde::de::{self, Deserializer};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};

use crate::error::MergeError;
use crate::types::{
    DeletedEntry, Digest, EntryId, MergeChanges, NullableField, Side, SideChange, UnixSeconds,
    deserialize_object_only, deserialize_present_nullable,
};

/// Pair of optional local/remote values where at least one side is present.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataSides<T> {
    /// Present on both local and remote sides.
    Both {
        /// Local side value.
        local: T,
        /// Remote side value.
        remote: T,
    },
    /// Present on the local side only.
    LocalOnly(T),
    /// Present on the remote side only.
    RemoteOnly(T),
}

impl<T> MetadataSides<T> {
    /// Construct [`MetadataSides`] from optional local and remote values.
    ///
    /// # Errors
    /// Returns [`MergeError::MissingBothSides`] if both sides are `None`.
    pub fn from_options(local: Option<T>, remote: Option<T>) -> Result<Self, MergeError> {
        match (local, remote) {
            (Some(local), Some(remote)) => Ok(Self::Both { local, remote }),
            (Some(local), None) => Ok(Self::LocalOnly(local)),
            (None, Some(remote)) => Ok(Self::RemoteOnly(remote)),
            (None, None) => Err(MergeError::MissingBothSides),
        }
    }

    /// Borrow the local value if present.
    #[must_use]
    pub const fn local(&self) -> Option<&T> {
        match self {
            Self::Both { local, .. } | Self::LocalOnly(local) => Some(local),
            Self::RemoteOnly(_) => None,
        }
    }

    /// Borrow the remote value if present.
    #[must_use]
    pub const fn remote(&self) -> Option<&T> {
        match self {
            Self::Both { remote, .. } | Self::RemoteOnly(remote) => Some(remote),
            Self::LocalOnly(_) => None,
        }
    }
}

/// One side's metadata for a non-volatile vault `CustomData` key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SideCustomData {
    /// Whole UTC Unix modification time, or `None` for legacy entries lacking a valid timestamp.
    pub time: Option<UnixSeconds>,
    /// Canonical SHA-256 digest of the UTF-8 value bytes.
    pub value_digest: Digest,
}

impl<'de> Deserialize<'de> for SideCustomData {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            #[serde(default, deserialize_with = "deserialize_present_nullable")]
            time: NullableField<UnixSeconds>,
            value_digest: Digest,
        }

        let raw: Raw = deserialize_object_only(deserializer)?;
        let time = raw.time.into_present("time")?;
        Ok(Self {
            time,
            value_digest: raw.value_digest,
        })
    }
}

/// One live vault `CustomData` key across local and/or remote sides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CustomDataEntryInput {
    /// Non-secret SHA-256 digest of the raw UTF-8 key name.
    pub key_id: Digest,
    /// Present side(s) for this key.
    pub sides: MetadataSides<SideCustomData>,
}

impl Serialize for CustomDataEntryInput {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        #[derive(Serialize)]
        struct Wire<'a> {
            key_id: Digest,
            local: Option<&'a SideCustomData>,
            remote: Option<&'a SideCustomData>,
        }

        Wire {
            key_id: self.key_id,
            local: self.sides.local(),
            remote: self.sides.remote(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for CustomDataEntryInput {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            key_id: Digest,
            #[serde(default, deserialize_with = "deserialize_present_nullable")]
            local: NullableField<SideCustomData>,
            #[serde(default, deserialize_with = "deserialize_present_nullable")]
            remote: NullableField<SideCustomData>,
        }

        let raw: Raw = deserialize_object_only(deserializer)?;
        let local = raw.local.into_present("local")?;
        let remote = raw.remote.into_present("remote")?;
        let sides = MetadataSides::from_options(local, remote)
            .map_err(|_| de::Error::custom("custom_data entry must have at least one side"))?;
        Ok(Self {
            key_id: raw.key_id,
            sides,
        })
    }
}

/// One `KEEPASSWM_DELETED_CUSTOM_DATA` tombstone entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DeletedCustomData {
    /// Non-secret SHA-256 digest of the deleted UTF-8 key name.
    pub key_id: Digest,
    /// Whole UTC Unix timestamp when the key was deleted.
    pub time: UnixSeconds,
}

impl<'de> Deserialize<'de> for DeletedCustomData {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            key_id: Digest,
            time: UnixSeconds,
        }

        let raw: Raw = deserialize_object_only(deserializer)?;
        Ok(Self {
            key_id: raw.key_id,
            time: raw.time,
        })
    }
}

/// Input section for vault `CustomData` entries and explicit deletion tombstones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CustomDataMergeInput {
    /// Live non-volatile custom data keys from local and/or remote sides.
    pub entries: Vec<CustomDataEntryInput>,
    /// Deletion tombstones present on the local side.
    pub deleted_local: Vec<DeletedCustomData>,
    /// Deletion tombstones present on the remote side.
    pub deleted_remote: Vec<DeletedCustomData>,
}

impl<'de> Deserialize<'de> for CustomDataMergeInput {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            entries: Vec<CustomDataEntryInput>,
            deleted_local: Vec<DeletedCustomData>,
            deleted_remote: Vec<DeletedCustomData>,
        }

        let raw: Raw = deserialize_object_only(deserializer)?;
        Ok(Self {
            entries: raw.entries,
            deleted_local: raw.deleted_local,
            deleted_remote: raw.deleted_remote,
        })
    }
}

/// Merged live vault `CustomData` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergedCustomDataItem {
    /// Non-secret SHA-256 digest of the key name.
    pub key_id: Digest,
    /// Side supplying the winning entry (`local` on exact ties).
    pub source: Side,
    /// Winning modification timestamp, or `None` if neither side carried a valid timestamp.
    pub time: Option<UnixSeconds>,
    /// Winning SHA-256 digest of the UTF-8 value bytes.
    pub value_digest: Digest,
}

/// Output section for merged vault `CustomData` entries and surviving tombstones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomDataMergeOutput {
    /// Surviving live entries sorted ascending by `key_id`.
    pub entries: Vec<MergedCustomDataItem>,
    /// Surviving deletion tombstones sorted ascending by `key_id`.
    pub deleted: Vec<DeletedCustomData>,
    /// Which sides changed relative to their input live entries and tombstones.
    pub changes: MergeChanges,
}

impl Serialize for CustomDataMergeOutput {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        #[derive(Serialize)]
        struct Wire<'a> {
            entries: &'a [MergedCustomDataItem],
            deleted: &'a [DeletedCustomData],
            local_changed: bool,
            remote_changed: bool,
        }

        Wire {
            entries: &self.entries,
            deleted: &self.deleted,
            local_changed: self.changes.local_changed(),
            remote_changed: self.changes.remote_changed(),
        }
        .serialize(serializer)
    }
}

/// One side's metadata for a custom icon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SideCustomIcon {
    /// Whole UTC Unix modification time, or `None` when absent.
    pub time: Option<UnixSeconds>,
    /// Canonical SHA-256 digest of the icon content.
    pub content_digest: Digest,
}

impl<'de> Deserialize<'de> for SideCustomIcon {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            #[serde(default, deserialize_with = "deserialize_present_nullable")]
            time: NullableField<UnixSeconds>,
            content_digest: Digest,
        }

        let raw: Raw = deserialize_object_only(deserializer)?;
        let time = raw.time.into_present("time")?;
        Ok(Self {
            time,
            content_digest: raw.content_digest,
        })
    }
}

/// One live custom icon across local and/or remote sides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CustomIconInput {
    /// Canonical custom icon UUID.
    pub id: EntryId,
    /// Present side(s) for this icon.
    pub sides: MetadataSides<SideCustomIcon>,
}

impl Serialize for CustomIconInput {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        #[derive(Serialize)]
        struct Wire<'a> {
            id: EntryId,
            local: Option<&'a SideCustomIcon>,
            remote: Option<&'a SideCustomIcon>,
        }

        Wire {
            id: self.id,
            local: self.sides.local(),
            remote: self.sides.remote(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for CustomIconInput {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            id: EntryId,
            #[serde(default, deserialize_with = "deserialize_present_nullable")]
            local: NullableField<SideCustomIcon>,
            #[serde(default, deserialize_with = "deserialize_present_nullable")]
            remote: NullableField<SideCustomIcon>,
        }

        let raw: Raw = deserialize_object_only(deserializer)?;
        let local = raw.local.into_present("local")?;
        let remote = raw.remote.into_present("remote")?;
        let sides = MetadataSides::from_options(local, remote)
            .map_err(|_| de::Error::custom("custom_icons item must have at least one side"))?;
        Ok(Self { id: raw.id, sides })
    }
}

/// Input section for custom icons and icon deletion tombstones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CustomIconsMergeInput {
    /// Live custom icons from local and/or remote sides.
    pub items: Vec<CustomIconInput>,
    /// Icon deletion tombstones present on the local side.
    pub deleted_local: Vec<DeletedEntry>,
    /// Icon deletion tombstones present on the remote side.
    pub deleted_remote: Vec<DeletedEntry>,
}

impl<'de> Deserialize<'de> for CustomIconsMergeInput {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            items: Vec<CustomIconInput>,
            deleted_local: Vec<DeletedEntry>,
            deleted_remote: Vec<DeletedEntry>,
        }

        let raw: Raw = deserialize_object_only(deserializer)?;
        Ok(Self {
            items: raw.items,
            deleted_local: raw.deleted_local,
            deleted_remote: raw.deleted_remote,
        })
    }
}

/// Merged live custom icon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergedCustomIcon {
    /// Canonical custom icon UUID.
    pub id: EntryId,
    /// Side supplying the winning icon (`local` on exact ties).
    pub source: Side,
    /// Winning modification timestamp, or `None` if neither side carried a valid timestamp.
    pub time: Option<UnixSeconds>,
    /// Winning SHA-256 digest of the icon content.
    pub content_digest: Digest,
}

/// Output section for merged custom icons and surviving icon tombstones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomIconsMergeOutput {
    /// Surviving live icons sorted ascending by `id`.
    pub items: Vec<MergedCustomIcon>,
    /// Surviving icon deletion tombstones sorted ascending by `id`.
    pub deleted: Vec<DeletedEntry>,
    /// Which sides changed relative to their input live icons and tombstones.
    pub changes: MergeChanges,
}

impl Serialize for CustomIconsMergeOutput {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        #[derive(Serialize)]
        struct Wire<'a> {
            items: &'a [MergedCustomIcon],
            deleted: &'a [DeletedEntry],
            local_changed: bool,
            remote_changed: bool,
        }

        Wire {
            items: &self.items,
            deleted: &self.deleted,
            local_changed: self.changes.local_changed(),
            remote_changed: self.changes.remote_changed(),
        }
        .serialize(serializer)
    }
}

/// One side's metadata for a group (folder).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SideGroup {
    /// Group `LastModificationTime`.
    pub time: UnixSeconds,
    /// Parent group UUID, or `None` for a root group.
    pub parent_id: Option<EntryId>,
    /// Group `LocationChanged` timestamp (merged via `max`, with `parent_id` tie-breaking).
    pub location_changed: UnixSeconds,
    /// SHA-256 digest of canonical group properties (excluding timestamps, parent, and children).
    pub properties_digest: Digest,
    /// Whether this group directly contains at least one live entry after `merge.plan`.
    pub has_live_entries: bool,
}

impl<'de> Deserialize<'de> for SideGroup {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            time: UnixSeconds,
            #[serde(default, deserialize_with = "deserialize_present_nullable")]
            parent_id: NullableField<EntryId>,
            location_changed: UnixSeconds,
            properties_digest: Digest,
            has_live_entries: bool,
        }

        let raw: Raw = deserialize_object_only(deserializer)?;
        let parent_id = raw.parent_id.into_present("parent_id")?;
        Ok(Self {
            time: raw.time,
            parent_id,
            location_changed: raw.location_changed,
            properties_digest: raw.properties_digest,
            has_live_entries: raw.has_live_entries,
        })
    }
}

/// One live group (folder) across local and/or remote sides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupInput {
    /// Canonical group UUID.
    pub id: EntryId,
    /// Present side(s) for this group.
    pub sides: MetadataSides<SideGroup>,
}

impl Serialize for GroupInput {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        #[derive(Serialize)]
        struct Wire<'a> {
            id: EntryId,
            local: Option<&'a SideGroup>,
            remote: Option<&'a SideGroup>,
        }

        Wire {
            id: self.id,
            local: self.sides.local(),
            remote: self.sides.remote(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for GroupInput {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            id: EntryId,
            #[serde(default, deserialize_with = "deserialize_present_nullable")]
            local: NullableField<SideGroup>,
            #[serde(default, deserialize_with = "deserialize_present_nullable")]
            remote: NullableField<SideGroup>,
        }

        let raw: Raw = deserialize_object_only(deserializer)?;
        let local = raw.local.into_present("local")?;
        let remote = raw.remote.into_present("remote")?;
        let sides = MetadataSides::from_options(local, remote)
            .map_err(|_| de::Error::custom("groups item must have at least one side"))?;
        Ok(Self { id: raw.id, sides })
    }
}

/// Input section for groups (folders) and group deletion tombstones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GroupsMergeInput {
    /// Live groups from local and/or remote sides.
    pub items: Vec<GroupInput>,
    /// Group deletion tombstones present on the local side.
    pub deleted_local: Vec<DeletedEntry>,
    /// Group deletion tombstones present on the remote side.
    pub deleted_remote: Vec<DeletedEntry>,
}

impl<'de> Deserialize<'de> for GroupsMergeInput {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            items: Vec<GroupInput>,
            deleted_local: Vec<DeletedEntry>,
            deleted_remote: Vec<DeletedEntry>,
        }

        let raw: Raw = deserialize_object_only(deserializer)?;
        Ok(Self {
            items: raw.items,
            deleted_local: raw.deleted_local,
            deleted_remote: raw.deleted_remote,
        })
    }
}

/// Merged live group (folder).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergedGroup {
    /// Canonical group UUID.
    pub id: EntryId,
    /// Side supplying the winning group properties (`local` on exact ties).
    pub source: Side,
    /// Winning `LastModificationTime`.
    pub time: UnixSeconds,
    /// Winning parent group UUID after cross-side cycle breaking (`None` for root groups).
    pub parent_id: Option<EntryId>,
    /// Merged `LocationChanged` (`max` across present sides).
    pub location_changed: UnixSeconds,
    /// Winning SHA-256 digest of canonical group properties.
    pub properties_digest: Digest,
}

/// Output section for merged groups and surviving group deletion tombstones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupsMergeOutput {
    /// Surviving live groups sorted ascending by `id`.
    pub items: Vec<MergedGroup>,
    /// Surviving group deletion tombstones sorted ascending by `id`.
    pub deleted: Vec<DeletedEntry>,
    /// Which sides changed relative to their input group metadata and tombstones.
    pub changes: MergeChanges,
}

impl Serialize for GroupsMergeOutput {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        #[derive(Serialize)]
        struct Wire<'a> {
            items: &'a [MergedGroup],
            deleted: &'a [DeletedEntry],
            local_changed: bool,
            remote_changed: bool,
        }

        Wire {
            items: &self.items,
            deleted: &self.deleted,
            local_changed: self.changes.local_changed(),
            remote_changed: self.changes.remote_changed(),
        }
        .serialize(serializer)
    }
}

/// Input describing master key difference and change timestamps (never raw key material).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct MasterKeyInput {
    /// Whether the local and remote composite keys differ.
    pub keys_differ: bool,
    /// Local database `MasterKeyChanged` timestamp.
    pub local_changed: UnixSeconds,
    /// Remote database `MasterKeyChanged` timestamp.
    pub remote_changed: UnixSeconds,
}

impl<'de> Deserialize<'de> for MasterKeyInput {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            keys_differ: bool,
            local_changed: UnixSeconds,
            remote_changed: UnixSeconds,
        }

        let raw: Raw = deserialize_object_only(deserializer)?;
        Ok(Self {
            keys_differ: raw.keys_differ,
            local_changed: raw.local_changed,
            remote_changed: raw.remote_changed,
        })
    }
}

/// Which database copy's master key wins synchronization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MasterKeySelection {
    /// Both databases already share the same composite key.
    KeepSame,
    /// Local master key is strictly newer; update remote.
    UseLocal,
    /// Remote master key is newer or tied; update local.
    UseRemote,
}

/// Output of master key sync selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MasterKeyOutput {
    /// Winning master key selection.
    pub selection: MasterKeySelection,
    /// Which sides must adopt the winning key.
    pub changes: MergeChanges,
}

impl Serialize for MasterKeyOutput {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        #[derive(Serialize)]
        struct Wire {
            selection: MasterKeySelection,
            local_changed: bool,
            remote_changed: bool,
        }

        Wire {
            selection: self.selection,
            local_changed: self.changes.local_changed(),
            remote_changed: self.changes.remote_changed(),
        }
        .serialize(serializer)
    }
}

/// One side's timestamp and canonical digest for a vault scalar metadata field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ScalarFieldSide {
    /// Field change timestamp.
    pub time: UnixSeconds,
    /// Canonical SHA-256 digest of the field value.
    pub value_digest: Digest,
}

impl<'de> Deserialize<'de> for ScalarFieldSide {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            time: UnixSeconds,
            value_digest: Digest,
        }

        let raw: Raw = deserialize_object_only(deserializer)?;
        Ok(Self {
            time: raw.time,
            value_digest: raw.value_digest,
        })
    }
}

/// Input pair for a single vault scalar metadata field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ScalarFieldInput {
    /// Local side timestamp and digest.
    pub local: ScalarFieldSide,
    /// Remote side timestamp and digest.
    pub remote: ScalarFieldSide,
}

impl<'de> Deserialize<'de> for ScalarFieldInput {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            local: ScalarFieldSide,
            remote: ScalarFieldSide,
        }

        let raw: Raw = deserialize_object_only(deserializer)?;
        Ok(Self {
            local: raw.local,
            remote: raw.remote,
        })
    }
}

/// Merged outcome for a single vault scalar metadata field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScalarFieldOutput {
    /// Side supplying the winning field value (`local` on exact ties).
    pub source: Side,
    /// Winning field timestamp.
    pub time: UnixSeconds,
    /// Winning canonical SHA-256 digest.
    pub value_digest: Digest,
    /// Which sides changed relative to their input `(time, value_digest)`.
    pub changes: MergeChanges,
}

impl Serialize for ScalarFieldOutput {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        #[derive(Serialize)]
        struct Wire {
            source: Side,
            time: UnixSeconds,
            value_digest: Digest,
            local_changed: bool,
            remote_changed: bool,
        }

        Wire {
            source: self.source,
            time: self.time,
            value_digest: self.value_digest,
            local_changed: self.changes.local_changed(),
            remote_changed: self.changes.remote_changed(),
        }
        .serialize(serializer)
    }
}

/// Input for the four synchronized vault scalar metadata fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct VaultScalarFieldsInput {
    /// Database name (`Name` / `NameChanged`).
    pub name: ScalarFieldInput,
    /// Database description (`Description` / `DescriptionChanged`).
    pub description: ScalarFieldInput,
    /// Default username (`DefaultUserName` / `DefaultUserNameChanged`).
    pub default_user_name: ScalarFieldInput,
    /// Canonical database settings (`Color` + `MemoryProtection` / `SettingsChanged`).
    pub settings: ScalarFieldInput,
}

impl<'de> Deserialize<'de> for VaultScalarFieldsInput {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            name: ScalarFieldInput,
            description: ScalarFieldInput,
            default_user_name: ScalarFieldInput,
            settings: ScalarFieldInput,
        }

        let raw: Raw = deserialize_object_only(deserializer)?;
        Ok(Self {
            name: raw.name,
            description: raw.description,
            default_user_name: raw.default_user_name,
            settings: raw.settings,
        })
    }
}

/// Output for the four synchronized vault scalar metadata fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct VaultScalarFieldsOutput {
    /// Merged database name outcome.
    pub name: ScalarFieldOutput,
    /// Merged database description outcome.
    pub description: ScalarFieldOutput,
    /// Merged default username outcome.
    pub default_user_name: ScalarFieldOutput,
    /// Merged canonical settings outcome.
    pub settings: ScalarFieldOutput,
}

/// Full input to `merge.plan_metadata` (rules version 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MetadataMergeInput {
    /// Vault `CustomData` entries and deletion tombstones.
    pub custom_data: CustomDataMergeInput,
    /// Custom icons and icon deletion tombstones.
    pub custom_icons: CustomIconsMergeInput,
    /// Groups (folders) and group deletion tombstones.
    pub groups: GroupsMergeInput,
    /// Master key difference flag and change timestamps.
    pub master_key: MasterKeyInput,
    /// Vault scalar metadata fields.
    pub fields: VaultScalarFieldsInput,
}

impl<'de> Deserialize<'de> for MetadataMergeInput {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            custom_data: CustomDataMergeInput,
            custom_icons: CustomIconsMergeInput,
            groups: GroupsMergeInput,
            master_key: MasterKeyInput,
            fields: VaultScalarFieldsInput,
        }

        let raw: Raw = deserialize_object_only(deserializer)?;
        Ok(Self {
            custom_data: raw.custom_data,
            custom_icons: raw.custom_icons,
            groups: raw.groups,
            master_key: raw.master_key,
            fields: raw.fields,
        })
    }
}

/// Full output of `merge.plan_metadata` (rules version 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataMergeOutput {
    /// Merged vault `CustomData` entries and surviving tombstones.
    pub custom_data: CustomDataMergeOutput,
    /// Merged custom icons and surviving icon tombstones.
    pub custom_icons: CustomIconsMergeOutput,
    /// Merged groups and surviving group tombstones.
    pub groups: GroupsMergeOutput,
    /// Master key sync selection.
    pub master_key: MasterKeyOutput,
    /// Merged vault scalar metadata fields.
    pub fields: VaultScalarFieldsOutput,
    /// Rollup of `local_changed` / `remote_changed` across all five sections.
    pub changes: MergeChanges,
}

impl Serialize for MetadataMergeOutput {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        #[derive(Serialize)]
        struct Wire<'a> {
            custom_data: &'a CustomDataMergeOutput,
            custom_icons: &'a CustomIconsMergeOutput,
            groups: &'a GroupsMergeOutput,
            master_key: &'a MasterKeyOutput,
            fields: &'a VaultScalarFieldsOutput,
            local_changed: bool,
            remote_changed: bool,
        }

        Wire {
            custom_data: &self.custom_data,
            custom_icons: &self.custom_icons,
            groups: &self.groups,
            master_key: &self.master_key,
            fields: &self.fields,
            local_changed: self.changes.local_changed(),
            remote_changed: self.changes.remote_changed(),
        }
        .serialize(serializer)
    }
}

/// Plan a deterministic vault metadata merge (`rules/merge-metadata.md`, rules version 1).
///
/// # Errors
/// Returns [`MergeError::DuplicateEntryId`] if a live `key_id` or `id` appears more than once,
/// [`MergeError::DuplicateDeletedId`] if a tombstone `key_id` or `id` appears more than once on
/// the same side, [`MergeError::SameSideLiveAndDeleted`] if the same `key_id` or `id` is both
/// live and deleted on the same side, or [`MergeError::InvalidGroupTree`] if a group hierarchy
/// contains a self-parent, dangling parent, single-side cycle, or cross-side root mismatch.
pub fn plan_metadata_merge(input: &MetadataMergeInput) -> Result<MetadataMergeOutput, MergeError> {
    let custom_data = plan_custom_data(&input.custom_data)?;
    let custom_icons = plan_custom_icons(&input.custom_icons)?;
    let groups = plan_groups(&input.groups)?;
    let master_key = plan_master_key(input.master_key);
    let fields = plan_scalar_fields(&input.fields);

    let all_changes = [
        custom_data.changes,
        custom_icons.changes,
        groups.changes,
        master_key.changes,
        fields.name.changes,
        fields.description.changes,
        fields.default_user_name.changes,
        fields.settings.changes,
    ];
    let local_change = bool_to_side_change(all_changes.iter().any(|c| c.local_changed()));
    let remote_change = bool_to_side_change(all_changes.iter().any(|c| c.remote_changed()));

    Ok(MetadataMergeOutput {
        custom_data,
        custom_icons,
        groups,
        master_key,
        fields,
        changes: MergeChanges::from_sides(local_change, remote_change),
    })
}

fn plan_custom_data(input: &CustomDataMergeInput) -> Result<CustomDataMergeOutput, MergeError> {
    let mut live_by_id: BTreeMap<Digest, MetadataSides<SideCustomData>> = BTreeMap::new();
    for entry in &input.entries {
        if live_by_id.insert(entry.key_id, entry.sides).is_some() {
            return Err(MergeError::DuplicateEntryId);
        }
    }

    let del_local = index_side_tombstones(
        input.deleted_local.iter().map(|d| (d.key_id, d.time)),
        &live_by_id,
        Side::Local,
    )?;
    let del_remote = index_side_tombstones(
        input.deleted_remote.iter().map(|d| (d.key_id, d.time)),
        &live_by_id,
        Side::Remote,
    )?;
    let merged_del = union_tombstones(&del_local, &del_remote);

    let mut all_ids: BTreeSet<Digest> = BTreeSet::new();
    all_ids.extend(live_by_id.keys().copied());
    all_ids.extend(merged_del.keys().copied());

    let mut entries = Vec::new();
    let mut deleted = Vec::new();

    for key_id in all_ids {
        if let Some(&sides) = live_by_id.get(&key_id) {
            let (source, time, value_digest) = select_custom_data_winner(sides);
            let deletion_wins = merged_del
                .get(&key_id)
                .is_some_and(|&del_time| time.is_none_or(|t| t < del_time));
            if deletion_wins {
                if let Some(&time) = merged_del.get(&key_id) {
                    deleted.push(DeletedCustomData { key_id, time });
                }
            } else {
                entries.push(MergedCustomDataItem {
                    key_id,
                    source,
                    time,
                    value_digest,
                });
            }
        } else if let Some(&time) = merged_del.get(&key_id) {
            deleted.push(DeletedCustomData { key_id, time });
        }
    }

    let local_changed =
        !custom_data_side_matches(&live_by_id, &del_local, &entries, &deleted, Side::Local);
    let remote_changed =
        !custom_data_side_matches(&live_by_id, &del_remote, &entries, &deleted, Side::Remote);

    Ok(CustomDataMergeOutput {
        entries,
        deleted,
        changes: MergeChanges::from_sides(
            bool_to_side_change(local_changed),
            bool_to_side_change(remote_changed),
        ),
    })
}

fn select_custom_data_winner(
    sides: MetadataSides<SideCustomData>,
) -> (Side, Option<UnixSeconds>, Digest) {
    match sides {
        MetadataSides::LocalOnly(local) => (Side::Local, local.time, local.value_digest),
        MetadataSides::RemoteOnly(remote) => (Side::Remote, remote.time, remote.value_digest),
        MetadataSides::Both { local, remote } => select_optional_time_winner(
            local.time,
            local.value_digest,
            remote.time,
            remote.value_digest,
        ),
    }
}

fn custom_data_side_matches(
    live_by_id: &BTreeMap<Digest, MetadataSides<SideCustomData>>,
    side_del: &BTreeMap<Digest, UnixSeconds>,
    merged_entries: &[MergedCustomDataItem],
    merged_deleted: &[DeletedCustomData],
    side: Side,
) -> bool {
    let side_live: Vec<(Digest, Option<UnixSeconds>, Digest)> = live_by_id
        .iter()
        .filter_map(|(&key_id, sides)| {
            side_value(sides, side).map(|s| (key_id, s.time, s.value_digest))
        })
        .collect();
    let merged_live: Vec<(Digest, Option<UnixSeconds>, Digest)> = merged_entries
        .iter()
        .map(|item| (item.key_id, item.time, item.value_digest))
        .collect();
    let side_deleted: Vec<(Digest, UnixSeconds)> = side_del.iter().map(|(&k, &t)| (k, t)).collect();
    let out_deleted: Vec<(Digest, UnixSeconds)> =
        merged_deleted.iter().map(|d| (d.key_id, d.time)).collect();
    (side_live, side_deleted) == (merged_live, out_deleted)
}

fn plan_custom_icons(input: &CustomIconsMergeInput) -> Result<CustomIconsMergeOutput, MergeError> {
    let mut live_by_id: BTreeMap<EntryId, MetadataSides<SideCustomIcon>> = BTreeMap::new();
    for item in &input.items {
        if live_by_id.insert(item.id, item.sides).is_some() {
            return Err(MergeError::DuplicateEntryId);
        }
    }

    let del_local = index_side_tombstones(
        input.deleted_local.iter().map(|d| (d.id, d.time)),
        &live_by_id,
        Side::Local,
    )?;
    let del_remote = index_side_tombstones(
        input.deleted_remote.iter().map(|d| (d.id, d.time)),
        &live_by_id,
        Side::Remote,
    )?;
    let merged_del = union_tombstones(&del_local, &del_remote);

    let mut all_ids: BTreeSet<EntryId> = BTreeSet::new();
    all_ids.extend(live_by_id.keys().copied());
    all_ids.extend(merged_del.keys().copied());

    let mut items = Vec::new();
    let mut deleted = Vec::new();

    for id in all_ids {
        if let Some(&sides) = live_by_id.get(&id) {
            let (source, time, content_digest) = select_custom_icon_winner(sides);
            // Custom icons require strictly greater modification time than the tombstone (time > del_time).
            let deletion_wins = merged_del
                .get(&id)
                .is_some_and(|&del_time| time.is_none_or(|t| t <= del_time));
            if deletion_wins {
                if let Some(&time) = merged_del.get(&id) {
                    deleted.push(DeletedEntry { id, time });
                }
            } else {
                items.push(MergedCustomIcon {
                    id,
                    source,
                    time,
                    content_digest,
                });
            }
        } else if let Some(&time) = merged_del.get(&id) {
            deleted.push(DeletedEntry { id, time });
        }
    }

    let local_changed =
        !custom_icons_side_matches(&live_by_id, &del_local, &items, &deleted, Side::Local);
    let remote_changed =
        !custom_icons_side_matches(&live_by_id, &del_remote, &items, &deleted, Side::Remote);

    Ok(CustomIconsMergeOutput {
        items,
        deleted,
        changes: MergeChanges::from_sides(
            bool_to_side_change(local_changed),
            bool_to_side_change(remote_changed),
        ),
    })
}

fn select_custom_icon_winner(
    sides: MetadataSides<SideCustomIcon>,
) -> (Side, Option<UnixSeconds>, Digest) {
    match sides {
        MetadataSides::LocalOnly(local) => (Side::Local, local.time, local.content_digest),
        MetadataSides::RemoteOnly(remote) => (Side::Remote, remote.time, remote.content_digest),
        MetadataSides::Both { local, remote } => select_optional_time_winner(
            local.time,
            local.content_digest,
            remote.time,
            remote.content_digest,
        ),
    }
}

fn custom_icons_side_matches(
    live_by_id: &BTreeMap<EntryId, MetadataSides<SideCustomIcon>>,
    side_del: &BTreeMap<EntryId, UnixSeconds>,
    merged_items: &[MergedCustomIcon],
    merged_deleted: &[DeletedEntry],
    side: Side,
) -> bool {
    let side_live: Vec<(EntryId, Option<UnixSeconds>, Digest)> = live_by_id
        .iter()
        .filter_map(|(&id, sides)| side_value(sides, side).map(|s| (id, s.time, s.content_digest)))
        .collect();
    let merged_live: Vec<(EntryId, Option<UnixSeconds>, Digest)> = merged_items
        .iter()
        .map(|item| (item.id, item.time, item.content_digest))
        .collect();
    let side_deleted: Vec<(EntryId, UnixSeconds)> =
        side_del.iter().map(|(&k, &t)| (k, t)).collect();
    let out_deleted: Vec<(EntryId, UnixSeconds)> =
        merged_deleted.iter().map(|d| (d.id, d.time)).collect();
    (side_live, side_deleted) == (merged_live, out_deleted)
}

struct GroupCandidate {
    source: Side,
    time: UnixSeconds,
    location_changed: UnixSeconds,
    properties_digest: Digest,
    /// True when the group cannot be removed by a tombstone (live on both sides, where
    /// same-side contradiction checks forbid any tombstone, or directly holding live entries).
    protected_from_tombstone: bool,
}

fn plan_groups(input: &GroupsMergeInput) -> Result<GroupsMergeOutput, MergeError> {
    let mut live_by_id: BTreeMap<EntryId, MetadataSides<SideGroup>> = BTreeMap::new();
    for item in &input.items {
        if live_by_id.insert(item.id, item.sides).is_some() {
            return Err(MergeError::DuplicateEntryId);
        }
    }

    let del_local = index_side_tombstones(
        input.deleted_local.iter().map(|d| (d.id, d.time)),
        &live_by_id,
        Side::Local,
    )?;
    let del_remote = index_side_tombstones(
        input.deleted_remote.iter().map(|d| (d.id, d.time)),
        &live_by_id,
        Side::Remote,
    )?;
    let merged_del = union_tombstones(&del_local, &del_remote);

    let (local_parents, remote_parents) = validate_group_forests(&live_by_id)?;
    let resolved_parent = resolve_group_parents(&live_by_id, &local_parents, &remote_parents)?;
    let candidates: BTreeMap<EntryId, GroupCandidate> = live_by_id
        .iter()
        .map(|(&id, &sides)| (id, select_group_candidate(sides)))
        .collect();
    let (items, deleted) = cascade_group_deletions(&resolved_parent, &candidates, &merged_del);

    let local_changed =
        !groups_side_matches(&live_by_id, &del_local, &items, &deleted, Side::Local);
    let remote_changed =
        !groups_side_matches(&live_by_id, &del_remote, &items, &deleted, Side::Remote);

    Ok(GroupsMergeOutput {
        items,
        deleted,
        changes: MergeChanges::from_sides(
            bool_to_side_change(local_changed),
            bool_to_side_change(remote_changed),
        ),
    })
}

type ParentMap = BTreeMap<EntryId, Option<EntryId>>;

fn validate_group_forests(
    live_by_id: &BTreeMap<EntryId, MetadataSides<SideGroup>>,
) -> Result<(ParentMap, ParentMap), MergeError> {
    let mut local_parents = BTreeMap::new();
    let mut remote_parents = BTreeMap::new();
    for (&id, sides) in live_by_id {
        if let Some(local) = sides.local() {
            local_parents.insert(id, local.parent_id);
        }
        if let Some(remote) = sides.remote() {
            remote_parents.insert(id, remote.parent_id);
        }
        if let MetadataSides::Both { local, remote } = sides
            && local.parent_id.is_none() != remote.parent_id.is_none()
        {
            return Err(MergeError::InvalidGroupTree);
        }
    }
    validate_single_side_forest(&local_parents)?;
    validate_single_side_forest(&remote_parents)?;
    Ok((local_parents, remote_parents))
}

fn validate_single_side_forest(
    side_parents: &BTreeMap<EntryId, Option<EntryId>>,
) -> Result<(), MergeError> {
    let mut done: BTreeSet<EntryId> = BTreeSet::new();
    for &start_id in side_parents.keys() {
        let mut visiting: BTreeSet<EntryId> = BTreeSet::new();
        let mut cur = Some(start_id);
        while let Some(node) = cur {
            if done.contains(&node) {
                break;
            }
            if !visiting.insert(node) {
                return Err(MergeError::InvalidGroupTree);
            }
            let Some(&parent_opt) = side_parents.get(&node) else {
                return Err(MergeError::InvalidGroupTree);
            };
            cur = parent_opt;
        }
        done.extend(visiting);
    }
    Ok(())
}

fn resolve_group_parents(
    live_by_id: &BTreeMap<EntryId, MetadataSides<SideGroup>>,
    local_parents: &BTreeMap<EntryId, Option<EntryId>>,
    remote_parents: &BTreeMap<EntryId, Option<EntryId>>,
) -> Result<BTreeMap<EntryId, Option<EntryId>>, MergeError> {
    let mut resolved_parent: BTreeMap<EntryId, Option<EntryId>> = BTreeMap::new();
    let mut pending_both: Vec<(UnixSeconds, EntryId, EntryId)> = Vec::new();

    for (&id, sides) in live_by_id {
        match sides {
            MetadataSides::LocalOnly(local) => {
                resolved_parent.insert(id, local.parent_id);
            }
            MetadataSides::RemoteOnly(remote) => {
                resolved_parent.insert(id, remote.parent_id);
            }
            MetadataSides::Both { local, remote } => {
                if let (Some(local_parent), Some(remote_parent)) =
                    (local.parent_id, remote.parent_id)
                {
                    let local_loc = (local.location_changed, local_parent);
                    let remote_loc = (remote.location_changed, remote_parent);
                    let (win_loc_time, win_parent) = local_loc.max(remote_loc);
                    pending_both.push((win_loc_time, win_parent, id));
                } else {
                    resolved_parent.insert(id, None);
                }
            }
        }
    }

    pending_both.sort_by(|a, b| b.cmp(a));
    for (_win_loc_time, win_parent, id) in pending_both {
        if reaches_group(win_parent, id, &resolved_parent) {
            let local_safe = find_safe_ancestor(id, local_parents, &resolved_parent)
                .ok_or(MergeError::InvalidGroupTree)?;
            let remote_safe = find_safe_ancestor(id, remote_parents, &resolved_parent)
                .ok_or(MergeError::InvalidGroupTree)?;
            let chosen = choose_safe_ancestor(local_safe, remote_safe);
            resolved_parent.insert(id, Some(chosen));
        } else {
            resolved_parent.insert(id, Some(win_parent));
        }
    }

    Ok(resolved_parent)
}

fn reaches_group(
    start: EntryId,
    target: EntryId,
    resolved_parent: &BTreeMap<EntryId, Option<EntryId>>,
) -> bool {
    let mut cur = Some(start);
    while let Some(node) = cur {
        if node == target {
            return true;
        }
        cur = resolved_parent.get(&node).copied().flatten();
    }
    false
}

fn find_safe_ancestor(
    start: EntryId,
    side_parents: &BTreeMap<EntryId, Option<EntryId>>,
    resolved_parent: &BTreeMap<EntryId, Option<EntryId>>,
) -> Option<(usize, EntryId)> {
    let mut hops: usize = 0;
    let mut cur = side_parents.get(&start).copied().flatten();
    while let Some(ancestor) = cur {
        hops = hops.saturating_add(1);
        if !reaches_group(ancestor, start, resolved_parent) {
            return Some((hops, ancestor));
        }
        cur = side_parents.get(&ancestor).copied().flatten();
    }
    None
}

fn choose_safe_ancestor(local: (usize, EntryId), remote: (usize, EntryId)) -> EntryId {
    match local.0.cmp(&remote.0) {
        Ordering::Less => local.1,
        Ordering::Greater => remote.1,
        Ordering::Equal => local.1.max(remote.1),
    }
}

fn cascade_group_deletions(
    resolved_parent: &BTreeMap<EntryId, Option<EntryId>>,
    candidates: &BTreeMap<EntryId, GroupCandidate>,
    merged_del: &BTreeMap<EntryId, UnixSeconds>,
) -> (Vec<MergedGroup>, Vec<DeletedEntry>) {
    let mut pending_children: BTreeMap<EntryId, usize> =
        resolved_parent.keys().map(|&id| (id, 0)).collect();
    for parent in resolved_parent.values().filter_map(|p| *p) {
        if let Some(count) = pending_children.get_mut(&parent) {
            *count = count.saturating_add(1);
        }
    }

    let mut ready: BTreeSet<EntryId> = pending_children
        .iter()
        .filter_map(|(&id, &count)| (count == 0).then_some(id))
        .collect();
    let mut surviving_subgroups: BTreeMap<EntryId, usize> = BTreeMap::new();
    let mut surviving_ids: BTreeSet<EntryId> = BTreeSet::new();
    let mut deleted_map: BTreeMap<EntryId, UnixSeconds> = merged_del
        .iter()
        .filter(|(id, _)| !candidates.contains_key(*id))
        .map(|(&id, &time)| (id, time))
        .collect();

    while let Some(id) = ready.pop_first() {
        let Some(cand) = candidates.get(&id) else {
            continue;
        };
        let parent_opt = resolved_parent.get(&id).copied().flatten();
        let has_surviving_children =
            cand.protected_from_tombstone || surviving_subgroups.get(&id).copied().unwrap_or(0) > 0;
        let deletion_wins = if parent_opt.is_none() || has_surviving_children {
            false
        } else {
            merged_del
                .get(&id)
                .is_some_and(|&del_time| cand.time < del_time)
        };

        if deletion_wins {
            if let Some(&time) = merged_del.get(&id) {
                deleted_map.insert(id, time);
            }
        } else {
            surviving_ids.insert(id);
            if let Some(parent) = parent_opt {
                surviving_subgroups
                    .entry(parent)
                    .and_modify(|count| *count = count.saturating_add(1))
                    .or_insert(1);
            }
        }

        if let Some(parent) = parent_opt
            && let Some(count) = pending_children.get_mut(&parent)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                ready.insert(parent);
            }
        }
    }

    let items = candidates
        .iter()
        .filter(|(id, _)| surviving_ids.contains(*id))
        .map(|(&id, cand)| MergedGroup {
            id,
            source: cand.source,
            time: cand.time,
            parent_id: resolved_parent.get(&id).copied().flatten(),
            location_changed: cand.location_changed,
            properties_digest: cand.properties_digest,
        })
        .collect();
    let deleted = deleted_map
        .into_iter()
        .map(|(id, time)| DeletedEntry { id, time })
        .collect();
    (items, deleted)
}

fn select_group_candidate(sides: MetadataSides<SideGroup>) -> GroupCandidate {
    match sides {
        MetadataSides::LocalOnly(local) => GroupCandidate {
            source: Side::Local,
            time: local.time,
            location_changed: local.location_changed,
            properties_digest: local.properties_digest,
            protected_from_tombstone: local.has_live_entries,
        },
        MetadataSides::RemoteOnly(remote) => GroupCandidate {
            source: Side::Remote,
            time: remote.time,
            location_changed: remote.location_changed,
            properties_digest: remote.properties_digest,
            protected_from_tombstone: remote.has_live_entries,
        },
        MetadataSides::Both { local, remote } => {
            let (source, time, properties_digest) = if (local.time, local.properties_digest)
                >= (remote.time, remote.properties_digest)
            {
                (Side::Local, local.time, local.properties_digest)
            } else {
                (Side::Remote, remote.time, remote.properties_digest)
            };
            GroupCandidate {
                source,
                time,
                location_changed: local.location_changed.max(remote.location_changed),
                properties_digest,
                protected_from_tombstone: true,
            }
        }
    }
}

fn groups_side_matches(
    live_by_id: &BTreeMap<EntryId, MetadataSides<SideGroup>>,
    side_del: &BTreeMap<EntryId, UnixSeconds>,
    merged_items: &[MergedGroup],
    merged_deleted: &[DeletedEntry],
    side: Side,
) -> bool {
    let side_live: Vec<(EntryId, UnixSeconds, Option<EntryId>, UnixSeconds, Digest)> = live_by_id
        .iter()
        .filter_map(|(&id, sides)| {
            side_value(sides, side).map(|s| {
                (
                    id,
                    s.time,
                    s.parent_id,
                    s.location_changed,
                    s.properties_digest,
                )
            })
        })
        .collect();
    let merged_live: Vec<(EntryId, UnixSeconds, Option<EntryId>, UnixSeconds, Digest)> =
        merged_items
            .iter()
            .map(|item| {
                (
                    item.id,
                    item.time,
                    item.parent_id,
                    item.location_changed,
                    item.properties_digest,
                )
            })
            .collect();
    let side_deleted: Vec<(EntryId, UnixSeconds)> =
        side_del.iter().map(|(&k, &t)| (k, t)).collect();
    let out_deleted: Vec<(EntryId, UnixSeconds)> =
        merged_deleted.iter().map(|d| (d.id, d.time)).collect();
    (side_live, side_deleted) == (merged_live, out_deleted)
}

fn plan_master_key(input: MasterKeyInput) -> MasterKeyOutput {
    if !input.keys_differ {
        return MasterKeyOutput {
            selection: MasterKeySelection::KeepSame,
            changes: MergeChanges::Neither,
        };
    }

    if input.local_changed > input.remote_changed {
        MasterKeyOutput {
            selection: MasterKeySelection::UseLocal,
            changes: MergeChanges::RemoteOnly,
        }
    } else {
        // Equal timestamps select remote (matching ownKeyWinsTie = false and Desktop Merger).
        MasterKeyOutput {
            selection: MasterKeySelection::UseRemote,
            changes: MergeChanges::LocalOnly,
        }
    }
}

fn plan_scalar_fields(input: &VaultScalarFieldsInput) -> VaultScalarFieldsOutput {
    VaultScalarFieldsOutput {
        name: plan_scalar_field(input.name),
        description: plan_scalar_field(input.description),
        default_user_name: plan_scalar_field(input.default_user_name),
        settings: plan_scalar_field(input.settings),
    }
}

fn plan_scalar_field(input: ScalarFieldInput) -> ScalarFieldOutput {
    let local_key = (input.local.time, input.local.value_digest);
    let remote_key = (input.remote.time, input.remote.value_digest);
    let (source, time, value_digest) = if local_key >= remote_key {
        (Side::Local, input.local.time, input.local.value_digest)
    } else {
        (Side::Remote, input.remote.time, input.remote.value_digest)
    };
    let winner_key = (time, value_digest);
    ScalarFieldOutput {
        source,
        time,
        value_digest,
        changes: MergeChanges::from_sides(
            bool_to_side_change(local_key != winner_key),
            bool_to_side_change(remote_key != winner_key),
        ),
    }
}

/// Compare `(time, digest)` where `Option<UnixSeconds>` orders `None < Some(t)` and
/// `Digest` orders unsigned bytes ascending; ties resolve to `Side::Local`.
fn select_optional_time_winner(
    local_time: Option<UnixSeconds>,
    local_digest: Digest,
    remote_time: Option<UnixSeconds>,
    remote_digest: Digest,
) -> (Side, Option<UnixSeconds>, Digest) {
    if (local_time, local_digest) >= (remote_time, remote_digest) {
        (Side::Local, local_time, local_digest)
    } else {
        (Side::Remote, remote_time, remote_digest)
    }
}

fn index_side_tombstones<K, V, I>(
    deleted: I,
    live_by_id: &BTreeMap<K, MetadataSides<V>>,
    side: Side,
) -> Result<BTreeMap<K, UnixSeconds>, MergeError>
where
    K: Ord + Copy,
    I: IntoIterator<Item = (K, UnixSeconds)>,
{
    let mut by_id: BTreeMap<K, UnixSeconds> = BTreeMap::new();
    for (key, time) in deleted {
        if by_id.insert(key, time).is_some() {
            return Err(MergeError::DuplicateDeletedId);
        }
        let live_on_same_side = live_by_id
            .get(&key)
            .is_some_and(|sides| side_value(sides, side).is_some());
        if live_on_same_side {
            return Err(MergeError::SameSideLiveAndDeleted);
        }
    }
    Ok(by_id)
}

fn union_tombstones<K: Ord + Copy>(
    local: &BTreeMap<K, UnixSeconds>,
    remote: &BTreeMap<K, UnixSeconds>,
) -> BTreeMap<K, UnixSeconds> {
    let mut merged = local.clone();
    for (&key, &time) in remote {
        merged
            .entry(key)
            .and_modify(|existing| *existing = (*existing).max(time))
            .or_insert(time);
    }
    merged
}

const fn side_value<T>(sides: &MetadataSides<T>, side: Side) -> Option<&T> {
    match side {
        Side::Local => sides.local(),
        Side::Remote => sides.remote(),
    }
}

const fn bool_to_side_change(changed: bool) -> SideChange {
    if changed {
        SideChange::Changed
    } else {
        SideChange::Unchanged
    }
}

# Metadata Merge Rules

- **Module:** `merge` (companion to [`rules/merge.md`](merge.md))
- **Rules version:** `1`
- **Operation:** `merge.plan_metadata`
- **Applies to:** Sync merge path in KeePassWM Desktop and KeePassWM Android for database metadata, custom data, custom icons, folders (groups), and master key selection.

---

## 1. Scope & Trust Boundary

`merge.plan_metadata` computes a deterministic, platform-independent merge plan for vault-level metadata outside entry revisions (`merge.plan`):

1. Vault `CustomData` entries and explicit deletion tombstones (`KEEPASSWM_DELETED_CUSTOM_DATA`).
2. Custom icons and icon deletion tombstones (`DeletedObjects`).
3. Groups (folders), parent placement with cross-side cycle breaking, and bottom-up group deletion tombstones (`DeletedObjects`).
4. Master key sync selection.
5. Vault scalar metadata fields (`name`, `description`, `default_user_name`, `settings`).

- **No secrets cross the boundary:** `keepasswm-core` never receives raw custom data values, pairing keys, passwords, icon image bytes, folder names, vault names, or descriptions. Host apps pass only non-secret digests (`key_id`, `value_digest`, `content_digest`, `properties_digest`), UUIDs (`EntryId`), booleans (`keys_differ`, `has_live_entries`), and whole-second UTC timestamps (`UnixSeconds`).
- **Digests remain sensitive:** Because digests are derived from vault metadata, neither `keepasswm-core` nor host apps may log, persist, or emit digests, identifiers, or timestamps in diagnostics or error messages.
- **Pure and deterministic:** `merge.plan_metadata` performs no I/O, networking, logging, clock reads, randomness, or global state mutation. Identical inputs always produce byte-for-byte identical outputs.
- **Ordering with `merge.plan`:** Host apps run `merge.plan` (entries and entry tombstones) first, apply the entry merge to determine which groups directly hold at least one live entry (`has_live_entries`), and then call `merge.plan_metadata`.

---

## 2. Primitive Types & Shared Conventions

This operation reuses the primitive types defined in [`rules/merge.md`](merge.md) Section 2:

| Type | Format & Constraint |
| :--- | :--- |
| **`EntryId` (`id`, `parent_id`)** | Canonical 32-character lowercase ASCII hex (`[0-9a-f]{32}`) of a 16-byte RFC 4122 KDBX UUID (used for custom icons and groups). |
| **`Digest` (`key_id`, `value_digest`, `content_digest`, `properties_digest`)** | Canonical 64-character lowercase ASCII hex (`[0-9a-f]{64}`) of a 32-byte SHA-256 digest. Compared in unsigned byte order (`0x00 < ... < 0xff`), identical to ASCII lexicographical order on lowercase hex. |
| **`UnixSeconds` (`time`, `location_changed`, `local_changed`, `remote_changed`)** | Whole UTC Unix epoch seconds (`i64`) in `[MIN_TIME, MAX_TIME]` (`[-62135596800, 253402300799]`, i.e., `0001-01-01T00:00:00Z` through `9999-12-31T23:59:59Z`). |
| **`Side`** | `"local"` or `"remote"`. When both sides tie identically on all compared fields, `"local"` is emitted as the `source` reference. |

### Tombstone Tie-Comparison Summary

Note the deliberate distinction between custom icons and all other tombstoned collections (matching KeePass 2.x, Android, and Desktop):

| Collection | Live Item Survives Tombstone When |
| :--- | :--- |
| Entries (`merge.plan`) | `live.current.time >= del_time` |
| Vault `CustomData` | `winner.time` is present AND `winner.time >= del_time` |
| Groups (folders) | Root group (`parent_id == null`), OR has a surviving child (`has_live_entries` or surviving subgroup), OR `winner.time >= del_time` |
| Custom Icons | `winner.time` is present AND `winner.time > del_time` (strict `>`) |

### Untyped KDBX `DeletedObjects` Classification & Recombination (`L3`)
KDBX stores entry, group, and custom-icon deletion tombstones in a single untyped `DeletedObjects` list. When splitting and recombining across `merge.plan` and `merge.plan_metadata`:
1. **Classification on input:** For each side, route a tombstone UUID `u` to:
   - `merge.plan` (`deleted_local`/`deleted_remote`) when `u` is live as an entry on the peer side or already present in the entry-history set;
   - `custom_icons` (`deleted_local`/`deleted_remote`) when `u` is live as a custom icon on the peer side;
   - `groups` (`deleted_local`/`deleted_remote`) when `u` is live as a group on the peer side;
   - For any tombstone UUID `u` not live in any collection on either side (tombstone-only), route it to one section consistently (e.g. `merge.plan` `deleted_*`) so it is preserved verbatim without duplication.
   - Because KDBX UUIDs share one namespace, a valid database never holds the same UUID live in two different collections or simultaneously live and deleted on the same side.
2. **Recombination on output:** Merge the surviving tombstone lists from `merge.plan`, `custom_icons`, and `groups` by taking the union keyed by UUID keeping `max(time)`, and **drop any UUID that survived live in any section** (entries, custom icons, or groups).

---

## 3. Section Rules

### 3.1 Vault `CustomData` (`custom_data`)

#### Volatile / Internal Keys (Host-Side Exclusion)
The following keys are excluded from payload merging and are **never** recorded as deletion tombstones (exact ordinal match):
- `_LAST_MODIFIED`
- `KPXC_RANDOM_SLUG`
- `KEEPASSWM_DELETED_CUSTOM_DATA`

#### Host-Side Tombstone Wire Format (`KEEPASSWM_DELETED_CUSTOM_DATA`)
Inside the KDBX database, hosts persist `CustomData` deletion tombstones under the reserved key `KEEPASSWM_DELETED_CUSTOM_DATA`:
- Compact JSON object with keys sorted in UTF-16 code unit / ordinal order (`QJsonObject` on Desktop, `StringComparer.Ordinal` on Android).
- Each property maps a non-volatile deleted key name (string) to an integer UTC Unix whole-second timestamp in `[MIN_TIME, MAX_TIME]` (`>= -62135596800` and `<= 253402300799`).
- Malformed JSON, non-object roots, non-numeric or fractional values, out-of-range timestamps, and volatile keys are ignored safely (fail safe: zero deletions applied from invalid entries).
- When the merged tombstone map is empty, the host removes the `KEEPASSWM_DELETED_CUSTOM_DATA` key from the database.
- Hosts compare parsed tombstone maps canonically (decoded key to integer UTC Unix seconds) rather than raw JSON strings, so raw UTF-8 vs `\uXXXX` escaping differences between Qt and .NET do not trigger spurious churn.
- KDBX 3.1 vaults upgrade to KDBX 4.1 on save when any non-auto-generated metadata `CustomData` item carries a valid `LastModificationTime` (so per-item modification timestamps are preserved across syncs).
- On mutation, host helpers (`set` / `remove`) clear any tombstone for a re-added key and remove any live key when recording a deletion, so valid hosts do not emit both a live entry and a tombstone for the same `key_id` on the same side.

#### Core Input Representation
For each non-volatile key present on at least one side, the host passes:
- `key_id`: raw UTF-8 SHA-256 (`SHA-256(utf8(key))`) (`Digest`).
- `local` / `remote`: either `null` or `{ "time": UnixSeconds | null, "value_digest": Digest }`, where `value_digest` is raw UTF-8 SHA-256 (`SHA-256(utf8(value))`) and `time` is `null` for legacy items lacking a valid modification timestamp in `[MIN_TIME, MAX_TIME]`.
- `deleted_local` / `deleted_remote`: arrays of `{ "key_id": Digest, "time": UnixSeconds }` parsed from each side's `KEEPASSWM_DELETED_CUSTOM_DATA` map.

#### Merge Algorithm
1. **Missing without tombstone:** A key present on one side and absent from the other side with **no** tombstone in `deleted_local` or `deleted_remote` is **never** deleted.
2. **Union tombstones:** Compute `merged_del` as the union of `deleted_local` and `deleted_remote`, keeping `max(del_local, del_remote)` when both sides contain the same `key_id`.
3. **Select live candidate** (for every `key_id` in `entries`):
   - **One-sided:** Choose the present side (`source` = that side).
   - **Both sides:**
     - If `value_digest` matches: keep the matching `value_digest` and the newer valid timestamp (`max` if both present, the present timestamp if only one has `time`, or `None` if neither). `source` is `"local"` when local already holds the winning timestamp (including exact ties), otherwise `"remote"`.
     - If `value_digest` differs: a valid `time` (`Some`) beats `None`; if both are `Some` and differ, the greater `time` wins; if tied (both `None` or equal `time`), the greater unsigned `value_digest` wins (commutative).
4. **Resolve against tombstones:** For every `key_id` with a tombstone `del_time` in `merged_del`:
   - If no live candidate exists: keep `{ "key_id", "time": del_time }` in `output.custom_data.deleted`.
   - If a live candidate exists and `winner.time` is `None` **or** `winner.time < del_time`: **deletion wins** — exclude the live entry and keep `{ "key_id", "time": del_time }` in `output.custom_data.deleted`.
   - If a live candidate exists and `winner.time >= del_time`: **live entry wins** — emit the live entry to `output.custom_data.entries` and drop the obsolete tombstone.
5. **Ordering:** Sort `output.custom_data.entries` and `output.custom_data.deleted` ascending by `key_id`.
6. **Change flags:** `local_changed` is `false` iff local's live map (`key_id -> (time, value_digest)`) equals `output.custom_data.entries` AND local's tombstone map (`key_id -> time`) equals `output.custom_data.deleted` (and symmetrically for `remote_changed`).

---

### 3.2 Custom Icons (`custom_icons`)

#### Core Input Representation
- `items`: array of `{ "id": EntryId, "local": SideCustomIcon | null, "remote": SideCustomIcon | null }` (at least one side non-null), where `SideCustomIcon` is `{ "time": UnixSeconds | null, "content_digest": Digest }` (`content_digest` computed via `kpwm-icon-digest-v1`).
- `deleted_local` / `deleted_remote`: arrays of `{ "id": EntryId, "time": UnixSeconds }` for deleted custom icon UUIDs.

#### Canonical Icon Digest (`kpwm-icon-digest-v1`)
Using the primitive encodings in [`rules/merge.md`](merge.md) Section 3, hosts feed these bytes into SHA-256 in exact order:
0. **Domain separator:** 20 ASCII bytes `"kpwm-icon-digest-v1\0"` (including trailing NUL byte `0x00`).
1. **Icon UUID:** 16 raw RFC 4122 bytes.
2. **Icon name:** `norm_str(icon_name)` (`u32_be(len) || norm_utf8(icon_name)`).
3. **Icon data:** `bytes(raw_icon_data)` (`u32_be(len) || raw_data`).

The higher unsigned 32-byte SHA-256 digest wins on equal UTC-second or both-missing `last_modified`.

#### Merge Algorithm
1. **Missing without tombstone:** An icon present on one side with no tombstone on the other side is **never** deleted.
2. **Union tombstones:** Compute `merged_del` keeping `max(del_local, del_remote)`.
3. **Select live candidate:**
   - **One-sided:** Choose the present side.
   - **Both sides:** A valid `time` (`Some`) beats `None`; greater `time` wins; if tied (both `None` or equal `time`), greater unsigned `content_digest` wins (commutative). If both `time` and `content_digest` match, `"local"` is the `source` reference. (When `content_digest` is identical and timestamps differ, the newer valid `time` wins by the same rule.)
4. **Resolve against tombstones:**
   - If no live candidate exists: keep `{ "id", "time": del_time }` in `output.custom_icons.deleted`.
   - If a live candidate exists and `winner.time` is `Some(t)` with **`t > del_time`** (strictly greater, matching KeePass 2.x / Android `PwDatabase.MergeInCustomIcons` and Desktop): **live icon wins** — emit to `output.custom_icons.items` and drop the obsolete tombstone.
   - Otherwise (`winner.time` is `None` or `winner.time <= del_time`): **deletion wins** — exclude the icon and keep `{ "id", "time": del_time }` in `output.custom_icons.deleted`.
5. **Ordering:** Sort `output.custom_icons.items` and `output.custom_icons.deleted` ascending by `id`.
6. **Change flags:** `local_changed` is `false` iff local's live map (`id -> (time, content_digest)`) equals `output.custom_icons.items` AND local's tombstone map (`id -> time`) equals `output.custom_icons.deleted` (and symmetrically for `remote_changed`).

---

### 3.3 Groups / Folders (`groups`)

#### Core Input Representation
- `items`: array of `{ "id": EntryId, "local": SideGroup | null, "remote": SideGroup | null }` (at least one side non-null), where `SideGroup` is:
  - `time`: `UnixSeconds` (group's `LastModificationTime`).
  - `parent_id`: `EntryId | null` (explicitly present nullable parent group UUID; `null` denotes a root group).
  - `location_changed`: `UnixSeconds` (group's `LocationChanged`).
  - `properties_digest`: `Digest` (computed via `kpwm-group-digest-v1`, excluding timestamps, parent, and child lists).
  - `has_live_entries`: `bool` (whether this group directly contains at least one live entry after `merge.plan`).
- `deleted_local` / `deleted_remote`: arrays of `{ "id": EntryId, "time": UnixSeconds }`.

#### Canonical Group Digest (`kpwm-group-digest-v1`)
Matching Desktop `computeGroupCanonicalDigest` (`src/core/Merger.cpp:517-565`) and using primitive encodings from [`rules/merge.md`](merge.md) Section 3, hosts feed these bytes into SHA-256 in exact order:
0. **Domain separator:** 21 ASCII bytes `"kpwm-group-digest-v1\0"` (including trailing NUL byte `0x00`).
1. **Group UUID:** 16 raw RFC 4122 bytes.
2. **Name:** `norm_str(name)`.
3. **Notes:** `norm_str(notes)`.
4. **Icon:** Let `has_custom = (custom_icon_uuid != 00000000000000000000000000000000)`. Hash `u32_be(0 if has_custom else max(0, icon_id)) || raw_16_bytes(custom_icon_uuid)`.
5. **Expiry:** `u8(1 if expires else 0) || i64_be(expiry_sec if expires and valid else 0)`.
6. **Default Auto-Type sequence:** `norm_str(default_auto_type_sequence)`.
7. **Auto-Type enabled:** `u32_be(enable_auto_type)` (`0 = Inherit`, `1 = Enable`, `2 = Disable`).
8. **Searching enabled:** `u32_be(enable_searching)` (`0 = Inherit`, `1 = Enable`, `2 = Disable`).
9. **Tags:** `norm_str(tags)`.
10. **CustomData:** Exclude volatile keys (`_LAST_MODIFIED`, `KPXC_RANDOM_SLUG`, `KEEPASSWM_DELETED_CUSTOM_DATA`). Sort remaining items ascending by raw UTF-8 key bytes. Hash `u32_be(count)`, then for each item: `bytes(key_utf8) || norm_str(value)`.

The higher unsigned 32-byte SHA-256 digest wins on equal `time`.

#### Single-Side Forest Validation
Before merging, validate that each side forms an acyclic forest (0 or more `parent_id: null` roots so merging databases with distinct root UUIDs remains closed and idempotent):
- Reject self-parent (`g.parent_id == Some(g.id)`), dangling `parent_id` (parent UUID not live on that same side), or any cycle on either side (`MergeError::InvalidGroupTree` -> `KPWM_STATUS_BAD_INPUT`).
- Across sides, for any group present on both sides, reject root/non-root mismatch (`local.parent_id.is_none() != remote.parent_id.is_none()`).

#### Merge Algorithm
1. **Missing without tombstone:** A group present on one side with no tombstone on the other side is **never** deleted.
2. **Union tombstones:** Compute `merged_del` keeping `max(del_local, del_remote)`.
3. **Select live properties candidate:**
   - **One-sided:** Choose the present side (`location_changed` and `has_live_entries` come from that side).
   - **Both sides:**
     - Compare `(local.time, local.properties_digest)` against `(remote.time, remote.properties_digest)`: later `time` wins; same-second tie breaks by greater unsigned `properties_digest` (commutative); exact tie emits `source: "local"`.
     - `location_changed` merges as `max(local.location_changed, remote.location_changed)`.
     - `has_live_entries` merges as `local.has_live_entries || remote.has_live_entries`.
4. **Resolve parents & break cross-side move cycles deterministically:**
   - For each non-root group present on both sides, the winning location tuple is `max((local.location_changed, local.parent_id), (remote.location_changed, remote.parent_id))` (later `location_changed` wins; same-second move tie breaks by greater unsigned `parent_id`, commutative).
   - Build `resolved_parent`:
     1. Insert all root nodes (`parent_id: null`) and all one-sided nodes (`LocalOnly` and `RemoteOnly`; guaranteed acyclic because each side is an acyclic forest and one-sided nodes only reference nodes on their own side).
     2. Sort all `Both` non-root nodes in **descending** order of `(win_location_changed, win_parent_id, id)` (strictly unique and commutative).
     3. For each node `u` in that order:
        - If `win_parent` does **not** reach `u` in `resolved_parent`, accept `resolved_parent[u] = Some(win_parent)`.
        - Otherwise (accepting `win_parent` would close a cross-side cycle), walk `u`'s `local` ancestor chain to find the first `(d_L, a_L)` that does not reach `u` in `resolved_parent`, and walk `u`'s `remote` ancestor chain to find the first `(d_R, a_R)` that does not reach `u` in `resolved_parent`. Pick the smaller hop count `d`, breaking `d_L == d_R` ties by greater `EntryId` (`a_L.max(a_R)`). *(When the losing side's direct parent does not cycle, it has `d = 1 < d_win >= 2` and is chosen automatically.)*
5. **Bottom-up (leaves-up) deletion cascade:**
   - Process all live groups in post-order (starting from leaves with zero pending children in `resolved_parent`).
   - Root groups (`resolved_parent[id] == null`) **always survive** and drop any tombstone.
   - For each non-root group `id`, let `has_surviving_children = has_live_entries || surviving_subgroups[id] > 0`.
   - The group is deleted iff `!has_surviving_children` **and** `merged_del[id]` exists with `winner.time < del_time`.
   - Whenever a non-root group survives, increment `surviving_subgroups[parent]` by 1 (ensuring no surviving group ever points to a deleted parent).
   - Tombstone-only IDs (not live on either side) remain in `output.groups.deleted` with their merged timestamp.
6. **Ordering:** Sort `output.groups.items` and `output.groups.deleted` ascending by `id`.
7. **Change flags:** `local_changed` is `false` iff local's live tuples `(id, time, parent_id, location_changed, properties_digest)` equal `output.groups.items` AND local's tombstone map `(id, time)` equals `output.groups.deleted` (and symmetrically for `remote_changed`). Because `source` and `has_live_entries` are not stored group properties, they are excluded from change-flag comparison; same-second moves to different parents and cycle-break re-parenting accurately report changes.

---

### 3.4 Master Key Sync Selection (`master_key`)

#### Core Input Representation
- `keys_differ`: `bool` — whether local and remote composite keys differ.
- `local_changed`: `UnixSeconds` — local database `MasterKeyChanged` timestamp.
- `remote_changed`: `UnixSeconds` — remote database `MasterKeyChanged` timestamp.

#### Merge Rule
- If `!keys_differ`: emit `selection: "keep_same"`, `local_changed: false`, `remote_changed: false`.
- If `keys_differ` and `local_changed > remote_changed`: emit `selection: "use_local"`, `local_changed: false`, `remote_changed: true`.
- If `keys_differ` and `remote_changed >= local_changed`: emit `selection: "use_remote"`, `local_changed: true`, `remote_changed: false`.

*(Equal-second master key ties intentionally choose `"use_remote"`, matching Android `ownKeyWinsTie = false` and Desktop `Merger::synchronizeMasterKeys`. Once applied, `keys_differ` becomes `false` and subsequent syncs settle cleanly.)*

---

### 3.5 Vault Scalar Metadata Fields (`fields`)

Applies independently to four database metadata fields:
- `name` (`value_digest` = `SHA-256(utf8(name))`)
- `description` (`value_digest` = `SHA-256(utf8(description))`)
- `default_user_name` (`value_digest` = `SHA-256(utf8(default_user_name))`)
- `settings` (canonical color and memory-protection settings; `value_digest` computed via `kpwm-settings-digest-v1`)

#### Canonical Settings Digest (`kpwm-settings-digest-v1`)
Using the primitive encodings in [`rules/merge.md`](merge.md) Section 3 (including `norm_color` and `norm_str` from Step 8), hosts feed these bytes into SHA-256 in exact order:
0. **Domain separator:** 24 ASCII bytes `"kpwm-settings-digest-v1\0"` (including trailing NUL byte `0x00`).
1. **Color:** `norm_str(norm_color(color))` where `norm_color` yields lowercase `#rrggbb` or `""`.
2. **Memory protection flags:** `u8(protect_title)`, `u8(protect_username)`, `u8(protect_password)`, `u8(protect_url)`, `u8(protect_notes)` (`1` or `0` each).

The higher unsigned 32-byte SHA-256 digest wins on equal `settings_changed`.

#### Core Input Representation
Each field is `{ "local": ScalarFieldSide, "remote": ScalarFieldSide }`, where `ScalarFieldSide` is `{ "time": UnixSeconds, "value_digest": Digest }`.

#### Merge Rule (per field)
- Strictly greater `time` wins.
- If `time` is equal and `value_digest` differs: greater unsigned `value_digest` wins (commutative).
- If both `time` and `value_digest` are equal: emit `source: "local"`, `local_changed: false`, `remote_changed: false`.
- Change flags: `local_changed` is `true` iff `(local.time, local.value_digest) != (winner.time, winner.value_digest)` (and symmetrically for `remote_changed`).

---

## 4. `merge.plan_metadata` JSON Schema & Validation

### Request Envelope
```json
{
  "op": "merge.plan_metadata",
  "rules": 1,
  "input": {
    "custom_data": {
      "entries": [
        {
          "key_id": "<64-lowercase-hex>",
          "local": { "time": 1766700000, "value_digest": "<64-lowercase-hex>" },
          "remote": null
        }
      ],
      "deleted_local": [],
      "deleted_remote": []
    },
    "custom_icons": {
      "items": [
        {
          "id": "<32-lowercase-hex>",
          "local": { "time": 1766700000, "content_digest": "<64-lowercase-hex>" },
          "remote": null
        }
      ],
      "deleted_local": [],
      "deleted_remote": []
    },
    "groups": {
      "items": [
        {
          "id": "<32-lowercase-hex>",
          "local": {
            "time": 1766700000,
            "parent_id": null,
            "location_changed": 1766699900,
            "properties_digest": "<64-lowercase-hex>",
            "has_live_entries": false
          },
          "remote": null
        }
      ],
      "deleted_local": [],
      "deleted_remote": []
    },
    "master_key": {
      "keys_differ": false,
      "local_changed": 1766700000,
      "remote_changed": 1766700000
    },
    "fields": {
      "name": {
        "local": { "time": 1766700000, "value_digest": "<64-lowercase-hex>" },
        "remote": { "time": 1766700000, "value_digest": "<64-lowercase-hex>" }
      },
      "description": {
        "local": { "time": 1766700000, "value_digest": "<64-lowercase-hex>" },
        "remote": { "time": 1766700000, "value_digest": "<64-lowercase-hex>" }
      },
      "default_user_name": {
        "local": { "time": 1766700000, "value_digest": "<64-lowercase-hex>" },
        "remote": { "time": 1766700000, "value_digest": "<64-lowercase-hex>" }
      },
      "settings": {
        "local": { "time": 1766700000, "value_digest": "<64-lowercase-hex>" },
        "remote": { "time": 1766700000, "value_digest": "<64-lowercase-hex>" }
      }
    }
  }
}
```

### Response Envelope
```json
{
  "op": "merge.plan_metadata",
  "rules": 1,
  "output": {
    "custom_data": {
      "entries": [
        {
          "key_id": "<64-lowercase-hex>",
          "source": "local",
          "time": 1766700000,
          "value_digest": "<64-lowercase-hex>"
        }
      ],
      "deleted": [],
      "local_changed": false,
      "remote_changed": true
    },
    "custom_icons": {
      "items": [
        {
          "id": "<32-lowercase-hex>",
          "source": "local",
          "time": 1766700000,
          "content_digest": "<64-lowercase-hex>"
        }
      ],
      "deleted": [],
      "local_changed": false,
      "remote_changed": true
    },
    "groups": {
      "items": [
        {
          "id": "<32-lowercase-hex>",
          "source": "local",
          "time": 1766700000,
          "parent_id": null,
          "location_changed": 1766699900,
          "properties_digest": "<64-lowercase-hex>"
        }
      ],
      "deleted": [],
      "local_changed": false,
      "remote_changed": true
    },
    "master_key": {
      "selection": "keep_same",
      "local_changed": false,
      "remote_changed": false
    },
    "fields": {
      "name": {
        "source": "local",
        "time": 1766700000,
        "value_digest": "<64-lowercase-hex>",
        "local_changed": false,
        "remote_changed": false
      },
      "description": {
        "source": "local",
        "time": 1766700000,
        "value_digest": "<64-lowercase-hex>",
        "local_changed": false,
        "remote_changed": false
      },
      "default_user_name": {
        "source": "local",
        "time": 1766700000,
        "value_digest": "<64-lowercase-hex>",
        "local_changed": false,
        "remote_changed": false
      },
      "settings": {
        "source": "local",
        "time": 1766700000,
        "value_digest": "<64-lowercase-hex>",
        "local_changed": false,
        "remote_changed": false
      }
    },
    "local_changed": false,
    "remote_changed": true
  }
}
```

Top-level `local_changed` and `remote_changed` equal the logical OR across `custom_data`, `custom_icons`, `groups`, `master_key`, and all four `fields`.

### Strict Input Rejection (`KPWM_STATUS_BAD_INPUT`)
`merge.plan_metadata` rejects any request violating:
1. Non-UTF-8 bytes, empty or oversized payload (`> KPWM_MAX_INPUT_BYTES`), malformed JSON, positional JSON arrays where JSON objects are expected, duplicate JSON keys, or unknown fields (`#[serde(deny_unknown_fields)]`).
2. Omitted nullable fields (`local`, `remote`, `time` in `custom_data` / `custom_icons`, and `parent_id` in `groups` must be explicitly present as a value or `null`).
3. Invalid `EntryId` (not `^[0-9a-f]{32}$`), invalid `Digest` (not `^[0-9a-f]{64}$`), or timestamp outside `[MIN_TIME, MAX_TIME]`.
4. Duplicate `key_id` within `custom_data.entries`, `custom_data.deleted_local`, or `custom_data.deleted_remote`; duplicate `id` within `custom_icons` or `groups` live lists or same-side deleted lists.
5. Any `custom_data`, `custom_icons`, or `groups` item with both `local: null` and `remote: null`.
6. Same-side contradiction: any `key_id` or `id` appearing as both live and deleted on the same side (for `custom_data`, `custom_icons`, or `groups`).
7. Invalid group tree (`MergeError::InvalidGroupTree`): self-parent, dangling `parent_id`, single-side cycle, or cross-side root/non-root mismatch (`local.parent_id.is_none() != remote.parent_id.is_none()`).

---

## 5. Host App Verification, Applying & Batching (`L4`)

Mirroring [`rules/merge.md`](merge.md) Section 7:
1. **Fail-closed on errors:** On any status other than `KPWM_STATUS_OK`, the host app MUST abort the metadata merge, leave the database untouched, skip upload, and show an error (never fall back silently).
2. **Pre-apply output verification:** Before mutating the database, the host app MUST verify:
   - Every input `key_id` / `id` across `custom_data`, `custom_icons`, and `groups` appears in either the surviving live list or the `deleted` list of its section (never both, and no unknown IDs appear).
   - Every emitted `source` refers to a side where that item existed in the input.
   - Every root group (`parent_id == null` in input) survived in `output.groups.items`.
   - `output.groups.items` forms a valid acyclic forest with zero dangling `parent_id` references (every non-null `parent_id` appears in `output.groups.items`).
3. **Applying:** Never delete a root group. Re-parent surviving groups to their emitted `parent_id`, apply `source` properties and `location_changed`, and recombine `DeletedObjects` as specified in Section 2 (`L3`).
4. **Batching large databases (`> KPWM_MAX_INPUT_BYTES`):**
   - `groups` MUST **never** be split across batches (tree validation, cycle breaking, and bottom-up cascade require the full group hierarchy).
   - `master_key` and `fields` MUST be sent intact in a single request.
   - If a full request exceeds 16 MiB (`KPWM_MAX_INPUT_BYTES`), only `custom_data` and `custom_icons` may be split across multiple requests by keeping each `key_id` / `id` together with its `deleted_local` / `deleted_remote` tombstone(s), verifying every batch returns `KPWM_STATUS_OK` before mutating, and OR-ing `local_changed` / `remote_changed` across batches. If a single request containing `groups` + `master_key` + `fields` alone exceeds 16 MiB, abort cleanly with an error.

---

## 6. Invariants (Automated Test Properties)

| Invariant | Guarantee |
| :--- | :--- |
| **Commutativity** | Swapping local and remote produces identical merged outputs with `local_changed` / `remote_changed` swapped, for all sections except equal-second `master_key` ties (which intentionally select `"use_remote"`). |
| **Idempotence** | Merging the merged state `(M, M)` always reports `local_changed == false` and `remote_changed == false` across all sections (with `master_key.keys_differ = false`). |
| **Valid acyclic group forest** | `output.groups.items` never contains self-parents, dangling `parent_id` references, or cycles, even under concurrent cross-side move cycles. |
| **Root group preservation** | Every root group (`parent_id == null`) always survives and drops any tombstone. |
| **No silent disappearance** | Every live item present on either side without a winning tombstone remains in the merged output. |
| **No tombstone resurrection** | Any tombstoned item without a winning live timestamp (`>= del_time` for `custom_data`/`groups`, `> del_time` for `custom_icons`, or surviving children/root status for `groups`) remains deleted with its merged tombstone preserved. |
| **Nested deletion cascade** | When a group and its empty descendants all carry tombstones newer than their `time` values (with no `has_live_entries`), the entire subtree is deleted bottom-up; a live entry or surviving subgroup anywhere underneath preserves all ancestors up to the root. |
| **Identical inputs settle** | Identical inputs (with `master_key.keys_differ = false`) yield zero changes on both sides. |

---

## 7. Shared Case File Format (`cases/merge_metadata/`)

Shared fixtures under `cases/merge_metadata/` verify `merge.plan_metadata` across Core, Desktop, and Android:
- **`cases/merge_metadata/digests.json`** (`kind: "metadata_digests"`, `rules: 1`): Verified golden vectors for `kpwm-icon-digest-v1`, `kpwm-settings-digest-v1`, `utf8_scalar_digest`, and `kpwm-group-digest-v1`.
- **`kind: "metadata_merge"`**: `{ "id", "description", "rules": 1, "kind": "metadata_merge", "input": <MetadataMergeInput>, "expected": <MetadataMergeOutput> }`.
- **`kind: "bad_input"`**: `{ "id", "description", "rules": 1, "kind": "bad_input", "expected_status": "BAD_INPUT", "request": <raw request envelope> }`.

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
3. Groups (folders) and group deletion tombstones (`DeletedObjects`).
4. Master key sync selection.
5. Vault scalar metadata fields (`name`, `description`, `default_user_name`, `settings`).

- **No secrets cross the boundary:** `keepasswm-core` never receives raw custom data values, pairing keys, passwords, icon image bytes, folder names, vault names, or descriptions. Host apps pass only non-secret digests (`key_id`, `value_digest`, `content_digest`, `properties_digest`), UUIDs (`EntryId`), booleans (`keys_differ`, `has_children`), and whole-second UTC timestamps (`UnixSeconds`).
- **Digests remain sensitive:** Because digests are derived from vault metadata, neither `keepasswm-core` nor host apps may log, persist, or emit digests, identifiers, or timestamps in diagnostics or error messages.
- **Pure and deterministic:** `merge.plan_metadata` performs no I/O, networking, logging, clock reads, randomness, or global state mutation. Identical inputs always produce byte-for-byte identical outputs.
- **Ordering with `merge.plan`:** Host apps run `merge.plan` (entries and entry tombstones) first, apply the entry merge to determine which groups remain non-empty (`has_children`), and then call `merge.plan_metadata`.

---

## 2. Primitive Types & Shared Conventions

This operation reuses the primitive types defined in [`rules/merge.md`](merge.md) Section 2:

| Type | Format & Constraint |
| :--- | :--- |
| **`EntryId` (`id`)** | Canonical 32-character lowercase ASCII hex (`[0-9a-f]{32}`) of a 16-byte RFC 4122 KDBX UUID (used for custom icons and groups). |
| **`Digest` (`key_id`, `value_digest`, `content_digest`, `properties_digest`)** | Canonical 64-character lowercase ASCII hex (`[0-9a-f]{64}`) of a 32-byte SHA-256 digest. Compared in unsigned byte order (`0x00 < ... < 0xff`), identical to ASCII lexicographical order on lowercase hex. |
| **`UnixSeconds` (`time`, `location_changed`, `local_changed`, `remote_changed`)** | Whole UTC Unix epoch seconds (`i64`) in `[MIN_TIME, MAX_TIME]` (`[-62135596800, 253402300799]`, i.e., `0001-01-01T00:00:00Z` through `9999-12-31T23:59:59Z`). |
| **`Side`** | `"local"` or `"remote"`. When both sides tie identically on all compared fields, `"local"` is emitted as the `source` reference. |

### Tombstone Tie-Comparison Summary

Note the deliberate distinction between custom icons and all other tombstoned collections (matching KeePass 2.x, Android, and Desktop):

| Collection | Live Item Survives Tombstone When |
| :--- | :--- |
| Entries (`merge.plan`) | `live.current.time >= del_time` |
| Vault `CustomData` | `winner.time` is present AND `winner.time >= del_time` |
| Groups (folders) | `has_children == true` OR `winner.time >= del_time` |
| Custom Icons | `winner.time` is present AND `winner.time > del_time` (strict `>`) |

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
- `key_id`: SHA-256 of raw UTF-8 key bytes (`Digest`).
- `local` / `remote`: either `null` or `{ "time": UnixSeconds | null, "value_digest": Digest }`, where `value_digest` is SHA-256 of the raw UTF-8 value bytes and `time` is `null` for legacy items lacking a valid modification timestamp in `[MIN_TIME, MAX_TIME]`.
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
  - `location_changed`: `UnixSeconds` (group's `LocationChanged`).
  - `properties_digest`: `Digest` (SHA-256 of canonical group properties, excluding timestamps and child lists).
  - `has_children`: `bool` (whether the group still contains any live entry or subgroup after `merge.plan`).
- `deleted_local` / `deleted_remote`: arrays of `{ "id": EntryId, "time": UnixSeconds }`.

#### Merge Algorithm
1. **Missing without tombstone:** A group present on one side with no tombstone on the other side is **never** deleted.
2. **Union tombstones:** Compute `merged_del` keeping `max(del_local, del_remote)`.
3. **Select live candidate:**
   - **One-sided:** Choose the present side (`location_changed` and `has_children` come from that side).
   - **Both sides:**
     - Compare `(local.time, local.properties_digest)` against `(remote.time, remote.properties_digest)`: later `time` wins; same-second tie breaks by greater unsigned `properties_digest` (commutative); exact tie emits `source: "local"`.
     - `location_changed` merges separately as `max(local.location_changed, remote.location_changed)`.
     - `has_children` merges as `local.has_children || remote.has_children`.
4. **Resolve against tombstones** (matching KeePass 2.x / Android `PwDatabase.ApplyDeletions` and Desktop `mergeDeletions`):
   - If no live candidate exists: keep `{ "id", "time": del_time }` in `output.groups.deleted`.
   - If a live candidate exists and **`has_children == true` OR `winner.time >= del_time`**: **live group wins** — emit to `output.groups.items` and drop the obsolete tombstone.
   - Otherwise (`!has_children && winner.time < del_time`): **deletion wins** — exclude the group and keep `{ "id", "time": del_time }` in `output.groups.deleted`.
5. **Ordering:** Sort `output.groups.items` and `output.groups.deleted` ascending by `id`.
6. **Change flags:** `local_changed` is `false` iff local's live map (`id -> (time, location_changed, properties_digest)`) equals `output.groups.items` AND local's tombstone map (`id -> time`) equals `output.groups.deleted` (and symmetrically for `remote_changed`). Because `has_children` is derived from the merged tree rather than stored as a group property, it is excluded from change-flag comparison.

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
- `name`
- `description`
- `default_user_name`
- `settings` (canonical color and memory-protection settings; `value_digest` computed via `kpwm-settings-digest-v1`)

#### Canonical Settings Digest (`kpwm-settings-digest-v1`)
Using the primitive encodings in [`rules/merge.md`](merge.md) Section 3, hosts feed these bytes into SHA-256 in exact order:
0. **Domain separator:** 24 ASCII bytes `"kpwm-settings-digest-v1\0"` (including trailing NUL byte `0x00`).
1. **Color:** `bytes(norm_color)` where `norm_color` is lowercase `#rrggbb` or `""`.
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
            "location_changed": 1766699900,
            "properties_digest": "<64-lowercase-hex>",
            "has_children": false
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
          "location_changed": 1766699900,
          "properties_digest": "<64-lowercase-hex>",
          "has_children": false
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
2. Omitted nullable fields (`local`, `remote`, and `time` in `custom_data` / `custom_icons` must be explicitly present as a value or `null`).
3. Invalid `EntryId` (not `^[0-9a-f]{32}$`), invalid `Digest` (not `^[0-9a-f]{64}$`), or timestamp outside `[MIN_TIME, MAX_TIME]`.
4. Duplicate `key_id` within `custom_data.entries`, `custom_data.deleted_local`, or `custom_data.deleted_remote`; duplicate `id` within `custom_icons` or `groups` live lists or same-side deleted lists.
5. Any `custom_data`, `custom_icons`, or `groups` item with both `local: null` and `remote: null`.
6. Same-side contradiction: any `key_id` or `id` appearing as both live and deleted on the same side (for `custom_data`, `custom_icons`, or `groups`).

---

## 5. Invariants (Automated Test Properties)

| Invariant | Guarantee |
| :--- | :--- |
| **Commutativity** | Swapping local and remote produces identical merged outputs with `local_changed` / `remote_changed` swapped, for all sections except equal-second `master_key` ties (which intentionally select `"use_remote"`). |
| **Idempotence** | Merging the merged state `(M, M)` always reports `local_changed == false` and `remote_changed == false` across all sections (with `master_key.keys_differ = false`). |
| **No silent disappearance** | Every live item present on either side without a winning tombstone remains in the merged output. |
| **No tombstone resurrection** | Any tombstoned item without a winning live timestamp (`>= del_time` for `custom_data`/`groups`, `> del_time` for `custom_icons`, or `has_children` for `groups`) remains deleted with its merged tombstone preserved. |
| **Non-empty group preservation** | Any group with `has_children == true` survives regardless of deletion tombstone timestamps. |
| **Identical inputs settle** | Identical inputs (with `master_key.keys_differ = false`) yield zero changes on both sides. |

---

## 6. Shared Case File Format (`cases/merge_metadata/`)

Shared fixtures under `cases/merge_metadata/` verify `merge.plan_metadata` across Core, Desktop, and Android:
- **`kind: "metadata_merge"`**: `{ "id", "description", "rules": 1, "kind": "metadata_merge", "input": <MetadataMergeInput>, "expected": <MetadataMergeOutput> }`.
- **`kind: "bad_input"`**: `{ "id", "description", "rules": 1, "kind": "bad_input", "expected_status": "BAD_INPUT", "request": <raw request envelope> }`.

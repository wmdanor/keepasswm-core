# Merge Rules

- **Module:** `merge`
- **Rules version:** `1`
- **Operation:** `merge.plan`
- **Applies to:** Sync merge path in KeePassWM Desktop and KeePassWM Android (not KeeShare, CLI merge, or manual non-sync merge modes).

---

## 1. Scope & Trust Boundary

`merge.plan` computes a deterministic, platform-independent merge plan for entry revisions and entry deletion tombstones during database sync.

- **No secrets cross the boundary:** `keepasswm-core` never receives entry titles, usernames, passwords, notes, attachments, URLs, tags, or custom fields. The host app computes each revision's canonical fingerprint (`kpwm-entry-digest-v1`) and canonical byte size (`kpwm-entry-size-v1`) in-process and passes only `(id, time, digest, size)` metadata plus deletion tombstones.
- **Fingerprints remain sensitive:** Because `kpwm-entry-digest-v1` is derived from entry secrets, neither `keepasswm-core` nor host apps may log, persist, or transmit digests or entry IDs in diagnostics or error messages.
- **Pure and deterministic:** `merge.plan` performs no I/O, networking, logging, clock reads, randomness, or global state mutation. Identical inputs always produce byte-for-byte identical outputs.
- **Out of scope for `merge.plan` Version 1:** Group moves/deletions, custom icons table, vault `CustomData`, master key selection, and database metadata settings other than adopting `output.effective_limits` (`HistoryMaxItems`/`HistoryMaxSize`, which is required by Section 7) are specified separately in [`rules/merge-metadata.md`](merge-metadata.md) (`merge.plan_metadata`, rules version `1`).

---

## 2. Terms & Primitive Types

| Term / Type | Definition |
| :--- | :--- |
| **Revision** | One version of an entry — either its `current` revision or an item in its `history`. |
| **`EntryId` (`id`)** | Canonical 32-character lowercase ASCII hexadecimal encoding (`[0-9a-f]{32}`) of the 16-byte RFC 4122 KDBX entry UUID. |
| **`UnixSeconds` (`time`)** | Whole UTC Unix epoch seconds as a signed 64-bit integer (`i64`). KDBX4 stores whole seconds only. Valid input range: `[-62135596800, 253402300799]` (`0001-01-01T00:00:00Z` through `9999-12-31T23:59:59Z`). |
| **`Digest` (`digest`)** | Canonical 64-character lowercase ASCII hexadecimal encoding (`[0-9a-f]{64}`) of the 32-byte `kpwm-entry-digest-v1` SHA-256 fingerprint. |
| **Digest order** | Unsigned lexicographical comparison of the 32 raw SHA-256 bytes, byte index `0` through `31` (`0x00 < 0x01 < ... < 0xff`). On canonical lowercase 64-hex strings, this is identical to ASCII lexicographical order (`'0'..'9' < 'a'..'f'`). |
| **`EntrySize` (`size`)** | Non-negative 64-bit integer (`u64`) byte size computed by `kpwm-entry-size-v1`. |
| **`HistoryLimit`** | Signed 64-bit integer (`i64`) where `-1` means **unlimited** and any value `>= 0` is a finite non-negative cap. Values `< -1` are rejected as `BAD_INPUT` (host apps must normalize any legacy negative KDBX limit to `-1` before calling `merge.plan`). |

---

## 3. Canonical Fingerprint (`kpwm-entry-digest-v1`)

Both KeePassWM Desktop and KeePassWM Android compute `kpwm-entry-digest-v1` identically byte-for-byte. Fixed cross-platform vectors live in [`cases/merge/fingerprints.json`](../cases/merge/fingerprints.json).

### Primitive Encodings
- `u8(v)`: 1 unsigned byte.
- `u32(v)`: 4 bytes, unsigned big-endian.
- `i64(v)`: 8 bytes, signed two's-complement big-endian.
- `bytes(b)`: `u32(len(b)) || b`.
- `norm_utf8(s)`: Starting from the UTF-8 bytes of `s`: (1) strip XML 1.0 invalid control characters (`byte < 0x20` other than `0x09` `\t`, `0x0A` `\n`, `0x0D` `\r`) and the UTF-8 encodings of `U+FFFE` (`0xEF 0xBF 0xBE`) and `U+FFFF` (`0xEF 0xBF 0xBF`), then (2) replace `"\r\n"` and bare `"\r"` with `"\n"` (so `"\r\x01\n"` becomes `"\n"`). *(This matches KeePassWM Android `PwEntryMergeUtil.CanonicalizeUtf8Into`; KeePassWM Desktop `Merger.cpp::normalizeNewlinesUtf8` currently implements step (2) only and will add step (1) when adopting these shared vectors.)*
- `norm_str(s)`: `bytes(norm_utf8(s))`.
- `trim_ascii(s)`: strip leading and trailing ASCII whitespace (`0x20` space, `0x09` `\t`, `0x0A` `\n`, `0x0D` `\r`, `0x0B` `\v`, `0x0C` `\f`).
- **Byte-order sorting:** All sorted collections below are ordered ascending by unsigned raw byte comparison (shorter prefix first).

### SHA-256 Input Layout
Feed the following fields into SHA-256 in exact order:

0. **Domain separator:** 21 ASCII bytes `"kpwm-entry-digest-v1\0"` (including trailing NUL byte `0x00`).
1. **Entry UUID:** 16 raw RFC 4122 bytes (not length-prefixed).
2. **Strings:** All entry string attributes, ensuring all 5 KDBX standard keys (`Notes`, `Password`, `Title`, `URL`, `UserName`) are present (defaulting any omitted standard key to `""`). Sort ascending by raw UTF-8 key bytes.
   - Hash `u32(count)`, then for each item: `bytes(key_utf8) || norm_str(value)`.
   - Keys are encoded as raw UTF-8 (not newline-normalized); values use `norm_str`.
   - Host apps must read protected string UTF-8 bytes directly and zeroize temporary buffers (never demoting protected secrets to unpinned plaintext strings where avoidable).
3. **Binaries (attachments):** All entry binary attachments, sorted ascending by raw UTF-8 attachment name bytes.
   - Hash `u32(count)`, then for each attachment: `bytes(name_utf8) || bytes(raw_data)`.
4. **Tags:** For each tag, apply `trim_ascii`; drop empty results; convert via `norm_utf8`; sort ascending by raw UTF-8 bytes; deduplicate exact duplicates.
   - Hash `u32(count)`, then for each canonical tag: `bytes(tag_utf8)`.
5. **OverrideUrl:** `norm_str(override_url)`.
6. **Expiry:** `u8(1 if expires else 0) || i64(unix_utc_seconds(expiry_time) if expires else 0)`. When `expires` is `false`, `expiry_time` is ignored and hashed as `0`.
7. **Icon:** Let `has_custom = (custom_icon_uuid != 00000000000000000000000000000000)`.
   - Hash `u32(0 if has_custom else max(0, icon_id)) || raw_16_bytes(custom_icon_uuid)`.
8. **Colors:** Define `norm_color(c)`: let `t = trim_ascii(c)`; if `len(t) == 7`, `t[0] == '#'`, and `t[1..7]` are ASCII hex (`[0-9a-fA-F]`), return lowercase `#rrggbb`; otherwise return `""`.
   - Hash `norm_str(norm_color(foreground_color)) || norm_str(norm_color(background_color))`.
9. **Auto-Type:**
   - `u8(1 if enabled else 0)`
   - `u32(max(0, obfuscation_options))`
   - `norm_str(default_sequence)`
   - Associations: convert each `(window, sequence)` to `(norm_utf8(window), norm_utf8(sequence))`, sort ascending by `(window_utf8, sequence_utf8)` as a multiset (preserving duplicates).
   - Hash `u32(count)`, then for each association: `bytes(window_utf8) || bytes(sequence_utf8)`.
10. **CustomData:** Exclude volatile auto-generated Desktop keys `_LAST_MODIFIED` and `KPXC_RANDOM_SLUG` (exact ordinal match). Sort remaining items ascending by raw UTF-8 key bytes.
    - Hash `u32(count)`, then for each item: `bytes(key_utf8) || norm_str(value)`.

### Explicitly Excluded from `kpwm-entry-digest-v1`
Parent group UUID, `CreationTime`, `LastModificationTime`, `LastAccessTime`, `LocationChanged`, `UsageCount`, nested `History`, `ExpiryTime` when `Expires == false`, `Protected` flags on strings/binaries/CustomData, `QualityCheck` (`excludeFromReports`), volatile CustomData keys (`_LAST_MODIFIED`, `KPXC_RANDOM_SLUG`), and per-item CustomData modification timestamps.

### Golden Vector Reference
The cross-platform golden vector in `cases/merge/fingerprints.json` (`id: "golden_v1"`) produces:
- **`kpwm-entry-digest-v1`:** `bd688e9cec8de21e2e7ff2466ee3ce920afe50dd936202ff815c45f3ee024246`
- **`kpwm-entry-size-v1`:** `160`

---

## 4. Canonical Entry Size (`kpwm-entry-size-v1`)

To prevent Desktop (`Entry::size()`) and Android (`PwEntry.GetSize()`) from pruning different history items under `history_max_size`, both apps compute each revision's `size` using one shared byte-count formula over the exact same canonical fields hashed by `kpwm-entry-digest-v1`:

```text
kpwm-entry-size-v1(entry) =
    sum over canonical Strings (all 5 standard keys + custom keys):
        len(key_utf8) + len(norm_utf8(value))
  + sum over Binaries (attachments):
        len(name_utf8) + len(raw_data)
  + sum over canonical deduplicated Tags:
        len(tag_utf8)
  + len(norm_utf8(override_url))
  + len(norm_utf8(auto_type.default_sequence))
  + sum over Auto-Type Associations:
        len(norm_utf8(window)) + len(norm_utf8(sequence))
  + sum over non-volatile CustomData (excluding "_LAST_MODIFIED" and "KPXC_RANDOM_SLUG"):
        len(key_utf8) + len(norm_utf8(value))
```

### Properties
- **Digest-to-size consistency:** Because every term depends strictly on canonical fields included in `kpwm-entry-digest-v1`, any two revisions with identical `kpwm-entry-digest-v1` **always** produce the exact same `kpwm-entry-size-v1` across platforms and across KDBX save/load cycles.
- **No nested history double-counting:** Nested `History` items are never included in a revision's own `size`.
- **No platform memory-layout overhead:** Fixed struct/pointer/UTF-16 overhead constants are excluded.

---

## 5. Core Merge Rules (1–7)

1. **Later current time wins:** When an entry is live on both sides, the `current` revision with the strictly greater `time` becomes the merged `current` revision (`winner`).
2. **Same-second tie-breaker:** When `local.current.time == remote.current.time`, the revision with the greater `digest` (unsigned byte order) becomes `winner`. If both `time` and `digest` are equal, the contents are identical and `local.current` is selected as the `source` reference.
3. **Distinct losing revision enters history:** If both sides have a live entry and `loser.digest != winner.digest`, `loser` is added to the history candidate pool. If `loser.digest == winner.digest`, no history item is created from `loser`.
4. **One history item per distinct content:** History holds at most one item per distinct `digest`. When duplicate digests appear in the candidate pool (including a losing edit that matches an older history item), the maximum clamped `effective_time` is kept.
5. **Distinct whole-second timestamps strictly earlier than `winner.time`:** No two revisions of an entry share a second, and every history revision has `time < winner.time`. Candidates with `time >= winner.time` are clamped to `winner.time - 1`; collisions are resolved downward to earlier free seconds by the Integrated Max-Digest Heap Sweep.
6. **History limits applied via Integrated Max-Digest Heap Sweep + greedy-skip size pruning:** Effective limits are resolved independently as the more generous limit of `limits_local` and `limits_remote`. Candidate placement and limit enforcement run together in a single downward sweep over free seconds using a max-digest heap of candidates with `effective_time >= cursor_time` (so a candidate displaced to an earlier second competes with older revisions there that have a higher digest), oversized items are skipped without blocking smaller older revisions that still fit, and any dropped distinct losing edit increments `losing_edits_trimmed`.
7. **Deletions:**
   - **Delete vs. edit:** Comparing the live side's `edit_time = live.current.time` against the other side's `deletion_time`:
     - If `edit_time >= deletion_time` (including same-second tie `edit_time == deletion_time`), the entry **survives** (stays live) and the superseded deletion tombstone is dropped.
     - If `edit_time < deletion_time`, the entry **stays deleted** and the tombstone at `deletion_time` is kept (this is not counted in `losing_edits_trimmed`).
   - **Delete vs. delete:** When both sides hold tombstones for the same `id`, keep one tombstone with `max(deleted_local.time, deleted_remote.time)`.
   - **One-sided tombstone:** A tombstone present on one side for an `id` absent from the other side is preserved in `output.deleted` so deletion propagates to all devices.

---

## 6. Exact Algorithm

### 6.1 Effective History Limits
Resolve `effective_limits` independently for item count and total byte size:

```text
effective_limit(a, b):
    if a == -1 or b == -1:
        return -1          # unlimited beats any finite cap
    return max(a, b)       # larger finite cap is more generous
```

- `effective_limits.history_max_items = effective_limit(limits_local.history_max_items, limits_remote.history_max_items)`
- `effective_limits.history_max_size  = effective_limit(limits_local.history_max_size,  limits_remote.history_max_size)`
- Host apps MUST store `effective_limits` into the merged database when applying the plan (see Section 7, "Host App Verification & Applying") so peers with differing or crossed limits converge instead of undoing each other's trimming.

### 6.2 Per-ID Resolution
Collect the sorted union of all `id` values across `entries`, `deleted_local`, and `deleted_remote`. For each `id` in ascending lexicographical order:

1. **Live on both sides (`local != null` and `remote != null`):** Run Section 6.3 on `(local, remote)`. Emit to `output.entries`.
2. **Live on one side, deleted on the other (`live != null` and `other_deleted_time` exists):**
   - If `live.current.time < other_deleted_time`: emit `{ "id": id, "time": other_deleted_time }` to `output.deleted`.
   - Else (`live.current.time >= other_deleted_time`): run Section 6.3 on `(live, null)` (or `(null, live)`). Emit to `output.entries` and drop the tombstone.
3. **Live on one side, absent on the other (`live != null`, no tombstone):** Run Section 6.3 on `(live, null)` (or `(null, live)`). Emit to `output.entries`.
4. **Deleted on one or both sides (not live on either side):** Emit `{ "id": id, "time": max(present deletion times) }` to `output.deleted`.

### 6.3 Live Entry Merge: Integrated Max-Digest Heap Sweep + Greedy-Skip `history_max_size`

Given `(local, remote)` with at least one side non-null, `max_items = effective_limits.history_max_items`, and `max_size = effective_limits.history_max_size`:

#### Step 1 — Select `winner` and optional `loser`
- If both `local` and `remote` are non-null:
  - Compare `(local.current.time, local.current.digest)` against `(remote.current.time, remote.current.digest)` (time first, then unsigned digest).
  - If `local >= remote`: `winner = local.current` (`source = { "side": "local", "kind": "current" }`). If `remote.current.digest != local.current.digest`, set `loser = remote.current` (`source = { "side": "remote", "kind": "current" }`); else `loser = None`.
  - Else (`remote > local`): `winner = remote.current` (`source = { "side": "remote", "kind": "current" }`). If `local.current.digest != remote.current.digest`, set `loser = local.current` (`source = { "side": "local", "kind": "current" }`); else `loser = None`.
- If only one side is non-null: `winner` is that side's `current` and `loser = None`.
- Record `losing_digest = Some(loser.digest)` if `loser` exists, else `None`.

#### Step 2 — Fast path for `max_items == 0`
- If `max_items == 0`:
  - `output.history = []`.
  - If `losing_digest` is `Some(_)`, increment `losing_edits_trimmed` by `1`.
  - Return `(winner, [])`. *(No candidate timestamps are clamped or placed in this fast path, so `winner.time == MIN_TIME` with a losing revision or history item at `MIN_TIME` succeeds when `max_items == 0`.)*

#### Step 3 — Candidate Pool, Clamping, and Digest Deduplication
- Build raw candidates from:
  - Every `local.history[i]` (`source = { "side": "local", "kind": "history", "index": i }`), if `local != null`.
  - Every `remote.history[i]` (`source = { "side": "remote", "kind": "history", "index": i }`), if `remote != null`.
  - `loser`, if `loser` is present.
- Note: existing history items whose `digest == winner.digest` (e.g., after a user reverts `A -> B -> A`) remain in the history candidate pool; only `loser` is excluded when `loser.digest == winner.digest` (Rule 3).
- **Clamp timestamps:** Let `MIN_TIME = -62135596800` (`0001-01-01T00:00:00Z`). For each raw candidate with timestamp `t`:
  - If `t >= winner.time`: if `winner.time == MIN_TIME`, no valid timestamp `< winner.time` exists in `[MIN_TIME, MAX_TIME]`, so return `KPWM_STATUS_BAD_INPUT`; otherwise set `effective_time = winner.time - 1`.
  - Else: `effective_time = t`.
- **Deduplicate by `digest`:** Group raw candidates by `digest`. For each distinct `digest`:
  - `effective_time = max(c.effective_time for c in group)`
  - `size = c.size` (validated identical across all occurrences of `digest` in this entry)
  - `source`: pick the unique representative by:
    1. Highest `effective_time`
    2. `side`: `"local"` before `"remote"`
    3. `kind`: `"current"` before `"history"`
    4. Lowest `history` `index` (`0, 1, 2, ...`)

#### Step 4 — Downward Max-Digest Heap Sweep with Greedy-Skip Size Pruning
- Group deduplicated candidates by `effective_time` into buckets sorted **descending** by `effective_time`.
- Initialize:
  - `heap`: max-heap ordered by `digest` descending (unsigned byte order; strictly unique keys).
  - `kept`: empty list of placed `(assigned_time, candidate)`.
  - `used_size = 0` (accumulated in `u128` or checked `u64` to prevent overflow).
  - `cursor_time = None`, `slots_exhausted = false`, `bucket_idx = 0`.
- Loop while `(max_items == -1 or len(kept) < max_items)`:
  1. If `heap` is empty:
     - If `bucket_idx >= len(buckets)`: break.
     - If not `slots_exhausted`:
       - Let `b_time = buckets[bucket_idx].effective_time`.
       - If `cursor_time is None` or `b_time < cursor_time`: set `cursor_time = b_time`.
  2. While `bucket_idx < len(buckets)` and (`slots_exhausted` or `buckets[bucket_idx].effective_time >= cursor_time`):
     - Push all candidates in `buckets[bucket_idx]` into `heap`.
     - `bucket_idx += 1`.
  3. If `heap` is empty: break.
  4. Pop candidate `cand` with maximum `digest` from `heap`.
  5. **Greedy-skip byte budget check:** If `max_size >= 0` and `used_size + cand.size > max_size`:
     - Discard `cand` and continue the loop **without** advancing `cursor_time` (the slot remains open for smaller candidates).
  6. **`MIN_TIME` lower-bound check:** If `slots_exhausted` (a previous item was already placed at `MIN_TIME`, leaving no free second `>= MIN_TIME`):
     - Return `KPWM_STATUS_BAD_INPUT`.
  7. Place `cand` at `assigned_time = cursor_time`:
     - Append `{ "source": cand.source, "time": cursor_time, "digest": cand.digest, "size": cand.size }` to `kept`.
     - `used_size += cand.size`.
     - If `cursor_time == MIN_TIME`: set `slots_exhausted = true` (the final placed item at `MIN_TIME` succeeds as long as no further fitting candidate needs placement); else set `cursor_time = cursor_time - 1`.
- Reverse `kept` so `output.history` is sorted **ascending by `time`** (oldest first, newest last, matching KDBX).

#### Step 5 — `losing_edits_trimmed` Counter
- If `losing_digest` is `Some(d)` and no item in `kept` has `item.digest == d`:
  - Increment `output.losing_edits_trimmed` by `1`.

### 6.4 Computing `local_changed` and `remote_changed`
`local_changed` is `false` **if and only if** all three conditions hold (and symmetrically for `remote_changed`):

1. **Identical live entry ID set:** The set of `id`s in `output.entries` equals the set of `id`s with `local != null` in `input.entries`.
2. **Identical live entry revisions:** For every entry `e` in `output.entries`, letting `L = input_local(e.id)`:
   - `(e.current.time, e.current.digest) == (L.current.time, L.current.digest)`
   - `len(e.history) == len(L.history)` and `[(h.time, h.digest) for h in e.history] == sorted((h.time, h.digest) for h in L.history)`.
   *(Comparing `L.history` as a length-preserving sorted sequence of `(time, digest)` pairs ignores arbitrary input list order while detecting any addition, removal, timestamp shift, or deduplication.)*
3. **Identical deletion tombstones:** The set of `(id, time)` pairs in `output.deleted` equals the set of `(id, time)` pairs in `input.deleted_local`.

Note: `local_changed` and `remote_changed` reflect only entry revisions and deletion tombstones (not database metadata settings such as `limits_local` vs `effective_limits`). Hosts still MUST persist `effective_limits` per Section 7 even when `local_changed` is `false` (and upload when `limits_remote != output.effective_limits`).

---

## 7. `merge.plan` JSON Schema & Validation

### Request Envelope
```json
{
  "op": "merge.plan",
  "rules": 1,
  "input": {
    "limits_local":  { "history_max_items": 10, "history_max_size": 6291456 },
    "limits_remote": { "history_max_items": 10, "history_max_size": 6291456 },
    "entries": [
      {
        "id": "00112233445566778899aabbccddeeff",
        "local": {
          "current": { "time": 1766700000, "digest": "<64-lowercase-hex>", "size": 160 },
          "history": [
            { "time": 1766699900, "digest": "<64-lowercase-hex>", "size": 152 }
          ]
        },
        "remote": {
          "current": { "time": 1766700000, "digest": "<64-lowercase-hex>", "size": 165 },
          "history": []
        }
      }
    ],
    "deleted_local":  [ { "id": "11111111111111111111111111111111", "time": 1766690000 } ],
    "deleted_remote": []
  }
}
```

- Within each `entries` element, `local` and `remote` are each either a `SideEntry` object (`{ "current": Revision, "history": [Revision, ...] }`) or `null` (when the entry is absent on that side). At least one of `local` or `remote` must be non-null.

### Response Envelope
```json
{
  "op": "merge.plan",
  "rules": 1,
  "output": {
    "effective_limits": { "history_max_items": 10, "history_max_size": 6291456 },
    "entries": [
      {
        "id": "00112233445566778899aabbccddeeff",
        "current": {
          "source": { "side": "remote", "kind": "current" },
          "time": 1766700000,
          "digest": "<64-lowercase-hex>",
          "size": 165
        },
        "history": [
          {
            "source": { "side": "local", "kind": "history", "index": 0 },
            "time": 1766699900,
            "digest": "<64-lowercase-hex>",
            "size": 152
          },
          {
            "source": { "side": "local", "kind": "current" },
            "time": 1766699999,
            "digest": "<64-lowercase-hex>",
            "size": 160
          }
        ]
      }
    ],
    "deleted": [
      { "id": "11111111111111111111111111111111", "time": 1766690000 }
    ],
    "local_changed": true,
    "remote_changed": true,
    "losing_edits_trimmed": 0
  }
}
```

- **`source` object:**
  - Current revision: `{ "side": "local" | "remote", "kind": "current" }` (no `index` field).
  - History revision: `{ "side": "local" | "remote", "kind": "history", "index": <0-based uint> }`.
- **Output ordering:** `output.entries` sorted ascending by `id`; each `entry.history` sorted ascending by `time` (oldest first); `output.deleted` sorted ascending by `id`.
- **`losing_edits_trimmed`:** Non-negative integer (`u64`), `0` in normal merges, incremented by `1` for each entry where a distinct losing `current` revision was dropped due to `history_max_items` or `history_max_size`. Host apps persist a cumulative local per-device counter in local app preferences/config — **never** inside the `.kdbx` database (see [issue #2](https://github.com/wmdanor/keepasswm-core/issues/2)).

### Strict Input Rejection (`KPWM_STATUS_BAD_INPUT`)
`merge.plan` MUST reject (returning `KPWM_STATUS_BAD_INPUT` with zero output) any request that violates:
1. Non-UTF-8 bytes, empty or oversized payload (`> KPWM_MAX_INPUT_BYTES`, 16 MiB; see **Batching Large Databases** below), malformed JSON, positional JSON arrays where objects are expected, duplicate JSON keys, or unknown fields (`#[serde(deny_unknown_fields)]`).
2. `history_max_items < -1` or `history_max_size < -1` in `limits_local` or `limits_remote`.
3. Any `id` not matching `^[0-9a-f]{32}$`.
4. Duplicate `id` within `entries`, within `deleted_local`, or within `deleted_remote`.
5. Any `entries` element with both `local: null` and `remote: null`.
6. Same-side contradiction: an `id` with `local != null` in `entries` that also appears in `deleted_local`, or `remote != null` that also appears in `deleted_remote`.
7. Any `digest` not matching `^[0-9a-f]{64}$`.
8. Any `time` outside `[MIN_TIME, MAX_TIME]` (`[-62135596800, 253402300799]`), or — when `max_items != 0` (after Section 6.3 Step 2) — clamping `winner.time - 1 < MIN_TIME` when a candidate has `t >= winner.time`, or attempting to place a fitting history candidate when no free second `>= MIN_TIME` remains (placing the final history item at `MIN_TIME` itself succeeds when no further fitting candidate needs placement). When `max_items == 0`, Section 6.3 Step 2 returns before clamping, so distinct current revisions at `MIN_TIME` succeed with `history: []` and `losing_edits_trimmed: 1`.
9. Any negative `size` (must be `u64`).
10. Digest/size contradiction: two revisions of the same entry having the same `digest` with different `size` values.

### Batching Large Databases
Because Section 6.2 resolves each entry `id` independently, if a full serialized `merge.plan` request exceeds `KPWM_MAX_INPUT_BYTES` (16 MiB / 16,777,216 bytes), the host app splits the sorted union of IDs across multiple requests, each `<= KPWM_MAX_INPUT_BYTES`:
1. Send the exact same `limits_local` and `limits_remote` in every batch.
2. Keep each `id`'s `entries` record (`local`/`remote`) and any `deleted_local`/`deleted_remote` tombstone for that same `id` together in the same batch.
3. Require every batch to return `KPWM_STATUS_OK` and pass **Host App Verification & Applying** below before mutating the database. If any batch fails — or if a single `id` alone exceeds `KPWM_MAX_INPUT_BYTES` — abort the entire merge, leave the database untouched, skip upload, and show an error (never apply partial batches or silently drop revisions).
4. Combine batch outputs: concatenate `entries` and `deleted` (preserving ascending `id` order), verify `effective_limits` is identical across batches, boolean OR `local_changed` and `remote_changed` across batches, and sum `losing_edits_trimmed` with checked/saturating `u64` addition.

### Host App Verification & Applying
- On any status other than `KPWM_STATUS_OK`, the host app MUST abort the merge, leave the database untouched, skip upload, and show an error (never fall back silently).
- Before mutating the database, the host app MUST verify that:
  1. Every `id` sent in `input` appears in either `output.entries` or `output.deleted` (never both, and no unknown `id`s appear).
  2. Every `source` reference points to an existing input revision on the named side (with in-bounds `index` for `"history"`), and its `digest` and `size` match the referenced input revision.
- When applying a verified plan:
  3. **Adopt `effective_limits`:** Store `output.effective_limits` into the merged database's `HistoryMaxItems` and `HistoryMaxSize`. If `limits_local != output.effective_limits`, save the updated local database even when `local_changed` is `false`; if `limits_remote != output.effective_limits`, upload the merged database even when `remote_changed` is `false`, so peers with differing or crossed limits converge on one shared limit pair instead of undoing each other's trimming.

---

## 8. Invariants (Automated Test Properties)

Every property below is checked by shared cases (`cases/merge/`) and randomized property tests (`proptest` in Steps 6–7):

| Invariant | Guarantee |
| :--- | :--- |
| **Same result** | Merging `(A, B)` produces the exact same `effective_limits`, `entries` (`current` and `history` `(time, digest, size)`), `deleted`, and `losing_edits_trimmed` as merging `(B, A)`, with `local_changed` and `remote_changed` swapped. |
| **Settles** | Merging the merged result `M` (carrying `output.effective_limits` as required by Section 7) with `A` or with `B` produces `local_changed == false` for `M` and keeps `effective_limits`, guaranteeing zero infinite sync/upload loops when hosts adopt `effective_limits`. |
| **Nothing disappears** | Every distinct content digest from `A` or `B` remains present in `current` or `history`, except what `effective_limits` (`history_max_items` / `history_max_size`) or a strictly newer deletion (`deletion_time > edit_time`) removed. |
| **The losing edit survives (refined)** | A distinct losing current edit **always survives** in `history` unless (a) `history_max_items` is already completely filled by strictly newer revisions, tied-second higher-digest revisions, or — after the losing edit is displaced to an earlier second — older revisions with a higher digest (including `history_max_items == 0`), or (b) its `kpwm-entry-size-v1` exceeds the remaining `history_max_size` budget. Whenever a losing edit is trimmed by history limits, `losing_edits_trimmed` is incremented by `1`. |
| **Three devices** | Three devices `D1`, `D2`, `D3` (adopting `output.effective_limits` per Section 7 on each sync) syncing pairwise in any order converge to one identical state (`D1 == D2 == D3`, including `effective_limits`) in a bounded number of syncs with zero loops. |
| **No invention** | Every revision in `output.entries` originates from an input revision on `local` or `remote` (verified via `source` and `digest`), and only its `time` may shift downward (`assigned_time <= original_time` and `assigned_time < winner.time`). |

---

## 9. Resolved Open Points (Section 2 Decisions & Rationales)

1. **Losing edit matches an older history item with full history** (`cases/merge/01_losing_edit_matches_older_history_full.json`):
   - **Decision:** All candidates (local history, remote history, and distinct losing current) enter one pool, clamped to `<= winner.time - 1`, then deduplicated by `digest` keeping `max(effective_time)`.
   - **Rationale:** The losing edit's newer timestamp promotes the duplicate digest ahead of older history items, so the oldest unrelated item is evicted instead of the losing edit.

2. **Consecutive-second revisions with full history** (`cases/merge/09_consecutive_seconds_full_history_loser_survives.json`, `10_consecutive_seconds_full_history_loser_trimmed.json`, `11_same_second_tie_loser_lower_digest_trimmed.json`, `33_displaced_loser_trimmed_by_strictly_older_revision.json`):
   - **Decision:** Integrated Max-Digest Heap Sweep + greedy-skip `history_max_size`, paired with the honest refined losing-edit invariant and `losing_edits_trimmed` monitoring counter ([issue #2](https://github.com/wmdanor/keepasswm-core/issues/2)).
   - **Rationale:** Unconditionally forcing a losing edit into a full history breaks `Settles` and `Three devices` convergence (causing infinite sync loops). Ordering the heap by original time instead of `digest` breaks `Settles` once an item shifts to an earlier second. The heap sweep mathematically guarantees 100% `Same result`, `Settles`, and `Three devices` convergence under strict KDBX limits (when hosts adopt `effective_limits`) while keeping the losing edit unless `history_max_items` is filled by strictly newer, tied-second higher-digest, or — after displacement — older higher-digest revisions, or `history_max_size` cannot fit it.

3. **History size limit formula** (`cases/merge/fingerprints.json`, `16_*`..`19_*`):
   - **Decision:** Define canonical `kpwm-entry-size-v1` (Section 4) over the exact canonical fields hashed by `kpwm-entry-digest-v1` (excluding nested history and volatile CustomData), and apply greedy-skip pruning during the downward heap sweep.
   - **Rationale:** Ensures identical fingerprints always produce identical byte sizes on Desktop and Android, and prevents one large attachment revision from silently blocking smaller older revisions that still fit within `history_max_size`.

4. **Conflicting database history limits** (`cases/merge/20_conflicting_db_limits_more_generous_wins.json`, `21_conflicting_db_limits_unlimited_beats_finite.json`):
   - **Decision:** More generous limit wins independently for `history_max_items` and `history_max_size` (`-1` unlimited beats any finite `>= 0`; otherwise `max(local, remote)`), and host apps MUST persist `output.effective_limits` into the merged database per Section 7.
   - **Rationale:** Never silently discards history just because one device has a tighter default limit, keeps `(local, remote)` completely symmetric, and prevents crossed limits from looping endlessly across syncs.

5. **Same-second edit changing only `protected` or `exclude_from_reports`** (`cases/merge/29_accepted_ignored_metadata_same_second.json`):
   - **Decision:** Accepted as identical content (`kpwm-entry-digest-v1` intentionally excludes `Protected` and `QualityCheck`/`excludeFromReports`).
   - **Rationale:** Matches existing v1 cross-platform digest semantics on Desktop and Android without introducing spurious same-second conflict churn.

6. **Three devices convergence** (`cases/merge/31_three_devices_full_history_and_size_limit.json`, `32_three_devices_same_second_tie_and_deletion.json`):
   - **Decision:** Guaranteed convergence to one identical state (`D1 == D2 == D3`) in any pairwise sync order with zero loops.
   - **Transparent note:** In rare 3-way same-second ties (or when a deletion meets an older edit before a newer edit resurrects the entry), the exact shifted timestamp of a displaced item (or whether a pre-deletion revision survived) can depend on which pair synced first — while all three devices still converge cleanly to one identical final state and settle completely.

7. **Same-second delete vs. edit** (`cases/merge/24_delete_vs_edit_same_second_keeps_edit.json`):
   - **Decision:** `edit_time >= deletion_time` keeps the entry alive and drops the superseded deletion tombstone.
   - **Rationale:** Never loses a user edit on a 1-second timestamp tie.

---

## 10. Shared Case File Format (`cases/merge/`)

All shared test files live under `cases/merge/` and are executed by Desktop (C++), Android (C#), and Core (Rust):

- **`cases/merge/fingerprints.json`**: Fixed cross-platform vectors checking both `kpwm-entry-digest-v1` and `kpwm-entry-size-v1` from plain KDBX entry fields.
- **`kind: "two_device"`** (`cases/merge/01_*.json`–`30_*.json`, `33_*.json`, `34_*.json`): Each file carries:
  - `id`, `description`, `rules: 1`, `kind: "two_device"`
  - `input`: exact `merge.plan` input shape, where every revision also includes plain-field `content` (alongside its verified `digest` and `size`) so Desktop/Android build real KDBX entries while Rust reads `(time, digest, size)` directly.
  - `expected`: exact `merge.plan` `output` object.
- **`kind: "three_device"`** (`cases/merge/31_*.json`, `32_*.json`): Each file carries:
  - `id`, `description`, `rules: 1`, `kind: "three_device"`
  - `devices`: three named database snapshots (`"a"`, `"b"`, `"c"`), each with `limits`, `entries`, and `deleted` (with plain-field `content` + verified `digest`/`size`).
  - `orders`: list of pairwise sync schedules (`name`, `steps` as `[side1, side2]` pairs, and `expected_final` converged state that all three devices must reach and settle on).
- **`kind: "bad_input"`** (`cases/merge/35_*.json`): Each file carries:
  - `id`, `description`, `rules: 1`, `kind: "bad_input"`
  - `expected_status`: `"BAD_INPUT"`
  - `request`: exact JSON request object (no `content` fields) that `merge.plan` must reject with `KPWM_STATUS_BAD_INPUT`.

### Plain-Field `content` Schema in Shared Cases
All fields in a revision's `content` object are optional and default to empty/standard KDBX values when omitted:

| Field | Type | Default | Notes |
| :--- | :--- | :--- | :--- |
| `title`, `username`, `password`, `url`, `notes` | `string` | `""` | Standard KDBX string attributes (`Title`, `UserName`, `Password`, `URL`, `Notes`). |
| `custom_strings` | `object<string, string>` | `{}` | Non-standard KDBX string attributes (must not repeat the 5 standard keys). |
| `protected_strings` | `array<string>` | `[]` | String keys marked `Protected=True` (ignored by `kpwm-entry-digest-v1` and `kpwm-entry-size-v1`). |
| `binaries` | `object<string, string>` | `{}` | Attachment name to standard Base64-encoded raw bytes. |
| `tags` | `array<string>` | `[]` | Raw entry tags (canonicalized by `trim_ascii`, non-empty, deduplicated, sorted). |
| `override_url` | `string` | `""` | Entry `OverrideURL`. |
| `expires` | `bool` | `false` | Whether the entry expires. |
| `expiry_time` | `i64` | `0` | UTC Unix seconds (ignored when `expires` is `false`). |
| `icon_id` | `u32` | `0` | Standard KDBX icon index (normalized to `0` when `custom_icon_uuid` is non-zero). |
| `custom_icon_uuid` | `string` (32 lowercase hex) | `"0000...0000"` | 16-byte RFC 4122 custom icon UUID (all zeroes = none). |
| `foreground_color`, `background_color` | `string` | `""` | Color string (normalized to lowercase `#rrggbb` or `""`). |
| `auto_type` | `object` | `{ "enabled": true, "obfuscation": 0, "default_sequence": "", "associations": [] }` | Each association is `{ "window": string, "sequence": string }`. |
| `custom_data` | `object<string, string>` | `{}` | KDBX CustomData key-value map (`_LAST_MODIFIED` and `KPXC_RANDOM_SLUG` are volatile and excluded). |
| `exclude_from_reports` | `bool` | `false` | KDBX `QualityCheck=false` / `excludeFromReports=true` (ignored by `kpwm-entry-digest-v1` and `kpwm-entry-size-v1`). |


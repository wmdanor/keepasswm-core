# SSH Sync Protocol Specification (`kpwm-sync-v1`)

- **Module:** `sync_protocol`
- **Protocol name:** `kpwm-sync-v1`
- **Protocol version:** `1` (`PROTOCOL_VERSION = 1`)
- **Wire encoding:** Length-prefixed Protocol Buffers (`proto3`), canonical schema in [`proto/sync_v1.proto`](../proto/sync_v1.proto) (`package keepasswm.sync.v1`)
- **Applies to:** Zero-knowledge SSH `ForceCommand` sync between KeePassWM clients (Desktop, Android) and the `keepasswm-syncd` server (`keepasswm-server`), tracked in [issue #6](https://github.com/wmdanor/keepasswm-core/issues/6).

---

## 1. Scope & Trust Boundary

`kpwm-sync-v1` defines the binary wire framing, canonical Protocol Buffers (`proto3`) schema, strong domain types, and strict validation rules for synchronizing encrypted `.kdbx` vault files over a full-duplex SSH `ForceCommand` stdin/stdout byte stream.

- **Transport security delegated to OpenSSH:** `sshd` provides 100% of transport confidentiality, integrity, and per-device public-key authentication. The sync server runs under a locked-down SSH user (`ForceCommand /usr/local/bin/keepasswm-syncd`, no shell, no SFTP, no port forwarding) reachable strictly over LAN or private VPN/mesh.
- **Zero-knowledge server:** The server never receives master passwords, key files, or decrypted entry data. It handles only opaque encrypted `.kdbx` ciphertext bytes, raw 32-byte SHA-256 digests of ciphertext bytes, vault filenames, sizes, and modification timestamps. Entry merging remains exclusively on clients via `merge.plan`.
- **Proven cross-platform Protobuf schema:** `proto/sync_v1.proto` is the canonical wire contract, implemented once in pure Rust (`crates/sync_protocol` via `prost`) and shared across the server (`keepasswm-syncd`), C++ Desktop, and C# Android through the versioned `keepasswm-core` C ABI (`crates/ffi` `sync.*` operations) with zero extra native Protobuf runtime dependencies. The implementation is verified against canonical hex wire vectors in `cases/sync-protocol/` and real `protoc --encode` / `protoc --decode` interoperability tests.
- **Pure and deterministic protocol crate:** `crates/sync_protocol` performs no filesystem I/O, networking, clock reads, randomness, logging, or global mutable state (`#![forbid(unsafe_code)]`), and requires no `build.rs` / `protoc` invocation during Rust compilation (preserving clean `musl` and Android NDK cross-builds). Identical inputs always produce byte-for-byte identical outputs.
- **No secret/input reflection in errors:** Static error descriptions in `ProtocolError` and server `ErrorResponse.message` values must never echo raw vault bytes, untrusted paths, or sensitive data.
- **Plain SFTP fallback:** Standard SSH/SFTP servers without `keepasswm-syncd` remain supported separately by clients.

---

## 2. Protocol Constants & Limits

| Constant | Value | Meaning |
| :--- | :--- | :--- |
| `PROTOCOL_NAME` | `"kpwm-sync-v1"` | Wire protocol identifier. |
| `PROTOCOL_VERSION` | `1` (`u32`) | Supported v1 protocol version integer. |
| `FRAME_PREFIX_LEN` | `4` (`usize`) | Length in bytes of the fixed big-endian unsigned 32-bit frame length prefix. |
| `MAX_HEADER_BYTES` | `16_384` (16 KiB) | Maximum wire length in bytes of any Protobuf frame header payload (excluding the 4-byte length prefix). |
| `MIN_KDBX_BYTES` | `12` (`u64`) | Minimum accepted `.kdbx` binary body size (4-byte primary signature + 4-byte secondary signature + 4-byte format version). |
| `MAX_VAULT_BYTES` | `67_108_864` (64 MiB, `u64`) | Maximum accepted `.kdbx` binary body size. |
| `MAX_VAULT_NAME_BYTES` | `128` | Maximum ASCII byte length of a `VaultName`. |
| `MAX_SERVER_VERSION_BYTES` | `64` | Maximum ASCII byte length of `HelloOkResponse.server_version`. |
| `MAX_FEATURES` | `32` | Maximum number of feature identifiers in `HelloOkResponse.features`. |
| `MAX_FEATURE_NAME_BYTES` | `64` | Maximum ASCII byte length of each feature identifier in `HelloOkResponse.features`. |
| `MAX_ERROR_MESSAGE_BYTES` | `256` | Maximum printable ASCII byte length of `ErrorResponse.message`. |

---

## 3. Wire Framing & Stream Resynchronization Rules

Every message on the stdin/stdout byte stream is a **frame** consisting of:

1. **4-byte length prefix:** An unsigned 32-bit big-endian integer (`u32`, `FRAME_PREFIX_LEN = 4`) giving `header_len`, the exact byte length of the Protobuf frame header that immediately follows.
   - `header_len` MUST satisfy `1 <= header_len <= MAX_HEADER_BYTES` (`16_384`).
   - `header_len == 0` MUST be rejected with `InvalidFraming` and the stream closed immediately.
   - `header_len > MAX_HEADER_BYTES` MUST be rejected with `HeaderTooLarge` and the stream closed immediately (before allocating a payload buffer).
   - A truncated prefix (`< 4` bytes before EOF) or a frame whose actual payload length does not match `header_len` MUST be rejected with `InvalidFraming`.
2. **Protobuf header payload:** Exact `header_len` bytes encoding either `keepasswm.sync.v1.ClientFrame` (client -> server) or `keepasswm.sync.v1.ServerFrame` (server -> client) per [`proto/sync_v1.proto`](../proto/sync_v1.proto).
   - Decoders MUST enforce valid Protocol Buffers wire syntax (rejecting truncated varints, invalid wire types 6/7, truncated length-delimited fields, invalid UTF-8 in `string` fields, and recursion-depth overflow) with `InvalidProtobuf`.
   - Unknown field numbers follow standard `proto3` skipping for forward compatibility (so a frame containing only an unrecognized `oneof` field leaves the `oneof` unset and is rejected as `UnknownOperation` or `UnknownMessageKind`); header allocation and parsing work remain strictly bounded by `MAX_HEADER_BYTES` (`16 KiB`).
   - Passing an empty slice (`0` bytes) directly to payload decoders MUST be rejected with `InvalidFraming`; passing `> MAX_HEADER_BYTES` bytes MUST be rejected with `HeaderTooLarge`.
3. **Optional raw binary body:**
   - Frames carrying vault ciphertext — specifically client `PutRequest` and server `GetOkResponse` — include `body_bytes` (in `[MIN_KDBX_BYTES, MAX_VAULT_BYTES]`), followed immediately on the byte stream by **exact `body_bytes` raw encrypted `.kdbx` bytes** with **zero base64 overhead and zero trailing delimiter**, allowing direct streaming to and from disk.
   - All other frames have no trailing binary body.

### Stream Desynchronization Safety (Mandatory)
- If the server rejects a client `PutRequest` on **any** error **before** reading its `body_bytes` payload (including `header_too_large`, `invalid_framing`, `invalid_protobuf`, `too_large`, `invalid_kdbx` for `body_bytes < MIN_KDBX_BYTES`, `invalid_vault_name`, or `invalid_vault_hash`), or encounters a truncated body / EOF before `body_bytes` bytes arrive, the server MUST emit its `ErrorResponse` frame (if framing allows) and **immediately close the connection**. It MUST NEVER continue reading from the stream, because unread binary vault bytes would otherwise be misinterpreted as a subsequent 4-byte length prefix and Protobuf frame.
- Similarly, if a client receives a malformed `GetOkResponse` header or EOF before `body_bytes` raw bytes arrive, the client MUST abort the operation and close the SSH session.

---

## 4. Strong Validated Domain Types

### 4.1 `VaultName`
A vault filename identifying a single `.kdbx` file in the server's flat vault directory:

- Length: `1..=128` ASCII bytes (effectively `6..=128` due to leading alphanumeric character + `.kdbx` suffix).
- Pattern: `^[A-Za-z0-9][A-Za-z0-9._-]*\.kdbx$` (case-sensitive `.kdbx` suffix).
- MUST NOT contain `".."` anywhere (e.g., `a..b.kdbx` and `a..kdbx` are rejected).
- Because the first character MUST be `[A-Za-z0-9]` and only `[A-Za-z0-9._-]` are permitted, path separators (`/`, `\`), leading dots (`.backups/`, `.keepasswm-syncd.lock`, `.hidden.kdbx`), whitespace, NUL, control characters, and non-ASCII bytes are permanently unreachable.
- **Cross-platform client note:** While Linux servers (`keepasswm-syncd`) safely store any valid `VaultName`, Windows clients MUST NOT materialize server-supplied `VaultName` strings directly as raw local filesystem paths without rejecting or remapping Windows reserved device stems (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`).

### 4.2 `VaultHash`
- Exact 32 raw bytes (`[u8; 32]`) representing the SHA-256 digest of the **encrypted** `.kdbx` file bytes.
- On the Protobuf wire (`bytes` fields), any length other than 32 bytes (when a hash is required or explicitly supplied) is rejected with `InvalidVaultHash`.
- For human display, diagnostics, and shared test fixtures, `VaultHash` formats as and parses from canonical 64-character lowercase ASCII hexadecimal (`^[0-9a-f]{64}$`); uppercase hex, wrong length, `0x` prefixes, and non-hex characters are rejected with `InvalidVaultHash`.

### 4.3 `RequestId`
- Client-chosen unsigned 64-bit integer (`u64` / Protobuf `uint64`) echoed verbatim in server responses across the full `0..=18_446_744_073_709_551_615` (`u64::MAX`) range (losslessly represented in Rust and as canonical base-10 ASCII strings across the `keepasswm-core` C FFI JSON boundary).
- Unsolicited server push events (`ChangedEvent`, `HeartbeatEvent`) MUST omit `ServerFrame.id`.

### 4.4 `BodyBytes`
- Non-negative 64-bit integer byte count constrained to `[MIN_KDBX_BYTES, MAX_VAULT_BYTES]` (`12..=67_108_864`).
- Values `< 12` fail with `BodyTooSmall`; values `> 67_108_864` fail with `BodyTooLarge`.

### 4.5 `VaultStat`
Protobuf message `keepasswm.sync.v1.VaultStat`:

```protobuf
message VaultStat {
  bool exists = 1;
  bytes sha256 = 2;
  uint64 size = 3;
  int64 mtime = 4;
}
```

- **Consistency invariant (mandatory on both decode and encode):**
  - If `exists == false`: `sha256` MUST be empty (`0` bytes), `size` MUST be `0`, and `mtime` MUST be `0` (`VaultStat::Missing`). Any non-empty `sha256` or non-zero `size`/`mtime` is rejected with `InvalidVaultStat`.
  - If `exists == true`: `sha256` MUST be exact 32 raw bytes (`VaultStat::Present { sha256, size, mtime }`, where `size` is `uint64` bytes and `mtime` is whole UTC Unix epoch seconds `int64`). An empty `sha256` with `exists == true` is rejected with `InvalidVaultStat`; a non-empty `sha256` with length `!= 32` is rejected with `InvalidVaultHash`.
- **Explicit message presence:** Whenever a parent message requires a `VaultStat` (`StatOkResponse.stat`, `ChangedEvent.stat`, or `ErrorResponse.current` for `ERROR_CODE_CONFLICT`), the `VaultStat` submessage MUST be explicitly present on the wire — even for `VaultStat::Missing` (which encodes as a 0-length embedded message, e.g., `0a 00` for field 1). Omitting the submessage is rejected (`InvalidVaultStat` for `StatOkResponse`/`ChangedEvent`, `InvalidErrorPayload` for `ErrorResponse`).

### 4.6 KDBX Magic Header Validation (`validate_kdbx_header`)
Before committing a `PutRequest` body (and when verifying a `GetOkResponse` body), implementations validate the leading bytes of the encrypted `.kdbx` payload:

- `bytes.len() >= 12` (`MIN_KDBX_BYTES`)
- Bytes `0..4` equal the KeePass primary signature `[0x03, 0xD9, 0xA2, 0x9A]`.
- Bytes `4..8` equal a valid KDBX secondary signature:
  - `[0x67, 0xFB, 0x4B, 0xB5]` (KDBX 3 / KDBX 4 release format), OR
  - `[0x66, 0xFB, 0x4B, 0xB5]` (KDBX 2 pre-release format).
- Bytes `8..12` are present (4-byte little-endian format version).
- Empty, truncated (`< 12` bytes), KeePass 1.x `.kdb` (`[0x65, 0xFB, 0x4B, 0xB5]`), and arbitrary non-KDBX files are rejected with `InvalidKdbxHeader` (`ErrorCode::InvalidKdbx`).

---

## 5. Client Requests (`ClientFrame` / `ClientRequest`)

`ClientFrame` carries `uint64 id = 1` and a mandatory `oneof request` (tags `2..=8`). A `ClientFrame` with no recognized `request` arm set MUST be rejected with `UnknownOperation`.

| Tag | Oneof Field | Message | Fields & Rules |
| :--- | :--- | :--- | :--- |
| `2` | `hello` | `HelloRequest` | `uint32 protocol_version = 1`. Decoder accepts any `u32` (including `0`, `2`, `u32::MAX`) so the server can detect `protocol_version != 1` and reply with `ERROR_CODE_UNSUPPORTED_VERSION`. |
| `3` | `ping` | `PingRequest` | Empty message (`{}`). Liveness check. |
| `4` | `stat` | `StatRequest` | `string vault = 1` (`VaultName`). Queries vault existence, SHA-256, size, and mtime without transferring ciphertext. |
| `5` | `get` | `GetRequest` | `string vault = 1` (`VaultName`). Downloads the latest encrypted `.kdbx` file. |
| `6` | `put` | `PutRequest` | `string vault = 1` (`VaultName`), `optional bytes expected_sha256 = 2`, `uint64 body_bytes = 3` (`BodyBytes`). Followed immediately by exact `body_bytes` raw `.kdbx` bytes. |
| `7` | `subscribe` | `SubscribeRequest` | `string vault = 1` (`VaultName`). Subscribes the session to unsolicited `ChangedEvent` push notifications and returns current `StatOkResponse`. |
| `8` | `unsubscribe` | `UnsubscribeRequest` | `string vault = 1` (`VaultName`). Stops `ChangedEvent` notifications for `vault`. |

### `PutRequest` Compare-and-Swap Semantics
- `expected_sha256` uses proto3 explicit presence (`optional bytes`):
  - **Absent (`None`):** Asserts the vault does not yet exist on the server (initial creation).
  - **Present (`Some(bytes)`):** MUST be exact 32 raw SHA-256 bytes (`VaultHash`) for compare-and-swap replacement. An explicitly present empty `bytes` value (`12 00`, 0 bytes) or any length `!= 32` is rejected with `InvalidVaultHash`.
- **Server semantics:** Acquire exclusive lock, verify current vault SHA-256 matches `expected_sha256` (`None` requires missing), verify exact `body_bytes` received and `validate_kdbx_header`, atomically replace the vault (`fsync` + `rename`) and rotate encrypted backup snapshot, then return `StatOkResponse` with the new `VaultStat` — or return `ErrorResponse` with `ERROR_CODE_CONFLICT` and `current: <winning VaultStat>` without modifying the vault.

---

## 6. Server Messages (`ServerFrame` / `ServerMessage`)

`ServerFrame` carries `optional uint64 id = 1` and a mandatory `oneof payload` (tags `2..=9`). A `ServerFrame` with no recognized `payload` arm set MUST be rejected with `UnknownMessageKind`.

### `ServerFrame.id` Presence Rules (Mandatory)
- **Non-error responses** (`HelloOkResponse`, `PongResponse`, `StatOkResponse`, `UnsubscribeOkResponse`, `GetOkResponse`): `id` MUST be explicitly present (`Some(id)`, including `Some(0)` encoded as `08 00`). Omitting `id` MUST be rejected with `InvalidResponseId`.
- **Error responses** (`ErrorResponse`): `id` is optional — `Some(id)` when the client request ID was decoded, or absent (`None`) when the client request frame could not be decoded.
- **Unsolicited push events** (`ChangedEvent`, `HeartbeatEvent`): `id` MUST be absent (`None`). Including `id` (even `id = 0`) MUST be rejected with `InvalidResponseId`.

### 6.1 Successful Responses

| Tag | Oneof Field | Message | Fields & Validation Rules |
| :--- | :--- | :--- | :--- |
| `2` | `hello_ok` | `HelloOkResponse` | `uint32 protocol_version = 1` (MUST equal `1`, else `UnsupportedVersion`), `string server_version = 2` (`1..=64` printable ASCII `0x20..=0x7E`, no leading/trailing space, else `InvalidServerVersion`), `uint64 max_vault_bytes = 3` (`BodyBytes` in `[12, 67_108_864]`), `repeated string features = 4` (`0..=32` unique identifiers, each `1..=64` bytes matching `^[a-z0-9][a-z0-9._-]*$`, else `InvalidFeatureList`). |
| `3` | `pong` | `PongResponse` | Empty message (`{}`). |
| `4` | `stat_ok` | `StatOkResponse` | `VaultStat stat = 1` (MUST be explicitly present on wire and satisfy `VaultStat` invariants). Used for `stat`, `put`, and `subscribe` responses. |
| `5` | `unsubscribe_ok` | `UnsubscribeOkResponse` | Empty message (`{}`). |
| `6` | `get_ok` | `GetOkResponse` | `bytes sha256 = 1` (exact 32 bytes, else `InvalidVaultHash`), `uint64 size = 2` (MUST equal `body_bytes`, else `InconsistentBodySize`), `int64 mtime = 3` (whole UTC Unix seconds), `uint64 body_bytes = 4` (`BodyBytes` in `[12, 67_108_864]`). Immediately followed by exact `body_bytes` raw `.kdbx` bytes. |

### 6.2 Error Responses (`ErrorResponse`, tag `7`)

```protobuf
message ErrorResponse {
  ErrorCode code = 1;
  string message = 2;
  VaultStat current = 3;
}
```

- `code`: MUST be one of `1..=8` below. `ERROR_CODE_UNSPECIFIED` (`0`) and any unrecognized enum integer (`< 0` or `> 8`) MUST be rejected with `InvalidErrorCode`.
- `message`: MUST be `1..=256` printable ASCII bytes (`0x20..=0x7E`), with no leading or trailing space (preventing empty/blank messages, ASCII control characters, C1 controls, Unicode bidi overrides, and Unicode line separators), and MUST NEVER contain vault secrets, paths, or raw binary data. Violations fail with `InvalidErrorMessage`.
- `current`: MUST be explicitly present (a valid `VaultStat`) **if and only if** `code == ERROR_CODE_CONFLICT`. Missing `current` on `CONFLICT` or present `current` on any other error code fails with `InvalidErrorPayload`.

#### `ErrorCode` Enum Catalog

| Proto Enum | Wire Value | Canonical Slug | Meaning |
| :--- | :---: | :--- | :--- |
| `ERROR_CODE_UNSPECIFIED` | `0` | *(rejected)* | Invalid sentinel value; MUST be rejected on the wire (`InvalidErrorCode`). |
| `ERROR_CODE_BAD_REQUEST` | `1` | `bad_request` | Malformed framing, Protobuf decode failure, missing/unknown operation, or schema violation. |
| `ERROR_CODE_UNSUPPORTED_VERSION` | `2` | `unsupported_version` | Client requested an unsupported protocol version in `HelloRequest`. |
| `ERROR_CODE_INVALID_VAULT_NAME` | `3` | `invalid_vault_name` | Vault name failed `VaultName` validation. |
| `ERROR_CODE_NOT_FOUND` | `4` | `not_found` | Requested vault does not exist (e.g., on `GetRequest`). |
| `ERROR_CODE_TOO_LARGE` | `5` | `too_large` | Vault or `body_bytes` exceeded `MAX_VAULT_BYTES` (or server's `max_vault_bytes`). |
| `ERROR_CODE_INVALID_KDBX` | `6` | `invalid_kdbx` | Uploaded payload was smaller than `MIN_KDBX_BYTES` or failed `validate_kdbx_header`. |
| `ERROR_CODE_CONFLICT` | `7` | `conflict` | `PutRequest.expected_sha256` did not match current server state (`current` carries the winning `VaultStat`). |
| `ERROR_CODE_INTERNAL_ERROR` | `8` | `internal_error` | Unexpected server I/O or lock error (never leaks internal paths or details). |

### 6.3 Unsolicited Push Events

| Tag | Oneof Field | Message | Fields & Validation Rules |
| :--- | :--- | :--- | :--- |
| `8` | `changed` | `ChangedEvent` | `string vault = 1` (`VaultName`), `VaultStat stat = 2` (MUST be explicitly present on wire, even when vault was removed). `ServerFrame.id` MUST be absent. |
| `9` | `heartbeat` | `HeartbeatEvent` | Empty message (`{}`). Periodic keepalive so clients detect dead SSH tunnels cleanly. `ServerFrame.id` MUST be absent. |

### 6.4 `ProtocolError` Catalog & `ErrorCode` Mapping

| Variant | Canonical Slug | Mapped Wire `ErrorCode` |
| :--- | :--- | :--- |
| `HeaderTooLarge` | `header_too_large` | `BadRequest` |
| `InvalidFraming` | `invalid_framing` | `BadRequest` |
| `InvalidProtobuf` | `invalid_protobuf` | `BadRequest` |
| `UnknownOperation` | `unknown_operation` | `BadRequest` |
| `UnknownMessageKind` | `unknown_message_kind` | `BadRequest` |
| `InvalidResponseId` | `invalid_response_id` | `BadRequest` |
| `InvalidErrorCode` | `invalid_error_code` | `BadRequest` |
| `UnsupportedVersion` | `unsupported_version` | `UnsupportedVersion` |
| `InvalidVaultName` | `invalid_vault_name` | `InvalidVaultName` |
| `InvalidVaultHash` | `invalid_vault_hash` | `BadRequest` |
| `BodyTooSmall` | `body_too_small` | `InvalidKdbx` |
| `BodyTooLarge` | `body_too_large` | `TooLarge` |
| `InconsistentBodySize` | `inconsistent_body_size` | `BadRequest` |
| `InvalidVaultStat` | `invalid_vault_stat` | `BadRequest` |
| `InvalidKdbxHeader` | `invalid_kdbx_header` | `InvalidKdbx` |
| `InvalidServerVersion` | `invalid_server_version` | `BadRequest` |
| `InvalidFeatureList` | `invalid_feature_list` | `BadRequest` |
| `InvalidErrorMessage` | `invalid_error_message` | `BadRequest` |
| `InvalidErrorPayload` | `invalid_error_payload` | `BadRequest` |

---

## 7. Shared Test Case File Format (`cases/sync-protocol/`)

Shared cross-platform wire vectors live under `cases/sync-protocol/` and are validated by `scripts/dev/validate-cases.py` and executed by Rust (`crates/sync_protocol/tests/shared_cases.rs` and `crates/sync_protocol/tests/protoc_interop.rs`), C++ (Desktop), and C# (Android):

| Kind | Schema |
| :--- | :--- |
| `valid_client_requests` | `{ id, description, protocol, kind, vectors: [{ id, description, framed_hex, payload_hex, expected_op, expected_id, expected_body_bytes }] }` — every `framed_hex` (`[4-byte BE len][payload]`) and `payload_hex` MUST decode cleanly and re-encode byte-for-byte identically, and `payload_hex` MUST decode cleanly with `protoc --decode=keepasswm.sync.v1.ClientFrame`. |
| `valid_server_messages` | `{ id, description, protocol, kind, vectors: [{ id, description, framed_hex, payload_hex, expected_kind, expected_id, expected_body_bytes }] }` — every `framed_hex` and `payload_hex` MUST decode cleanly and re-encode byte-for-byte identically, and `payload_hex` MUST decode cleanly with `protoc --decode=keepasswm.sync.v1.ServerFrame`. |
| `invalid_vault_names` | `{ id, description, protocol, kind, vectors: [{ id, description, value }] }` — every `value` MUST be rejected by `VaultName::parse`. |
| `invalid_hashes` | `{ id, description, protocol, kind, vectors: [{ id, description, value }] }` — every `value` MUST be rejected by `VaultHash::parse_hex`. |
| `invalid_client_frames` | `{ id, description, protocol, kind, vectors: [{ id, description, (framed_hex \| payload_hex \| oversized_payload_bytes), expected_error }] }` — every frame/payload MUST be rejected with `expected_error`. |
| `invalid_server_frames` | `{ id, description, protocol, kind, vectors: [{ id, description, (framed_hex \| payload_hex \| oversized_payload_bytes), expected_error }] }` — every frame/payload MUST be rejected with `expected_error`. |
| `kdbx_headers` | `{ id, description, protocol, kind, vectors: [{ id, description, bytes_hex, valid }] }` — every byte sequence MUST be accepted (`valid: true`) or rejected (`valid: false`) by `validate_kdbx_header`. |

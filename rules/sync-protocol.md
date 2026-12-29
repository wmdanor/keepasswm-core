# SSH Sync Protocol Specification (`kpwm-sync-v1`)

- **Module:** `sync_protocol`
- **Protocol name:** `kpwm-sync-v1`
- **Protocol version:** `1` (`PROTOCOL_VERSION = 1`)
- **Applies to:** Zero-knowledge SSH `ForceCommand` sync between KeePassWM clients (Desktop, Android) and the `keepasswm-syncd` server (`keepasswm-server`), tracked in [issue #6](https://github.com/wmdanor/keepasswm-core/issues/6).

---

## 1. Scope & Trust Boundary

`kpwm-sync-v1` defines the wire framing, domain types, strict validation rules, and message schemas for synchronizing encrypted `.kdbx` vault files over a full-duplex SSH `ForceCommand` stdin/stdout byte stream.

- **Transport security delegated to OpenSSH:** `sshd` provides 100% of transport confidentiality, integrity, and per-device public-key authentication. The sync server runs under a locked-down SSH user (`ForceCommand /usr/local/bin/keepasswm-syncd`, no shell, no SFTP, no port forwarding) reachable strictly over LAN or private VPN/mesh.
- **Zero-knowledge server:** The server never receives master passwords, key files, or decrypted entry data. It handles only opaque encrypted `.kdbx` ciphertext bytes, SHA-256 digests of ciphertext bytes, vault filenames, sizes, and modification timestamps. Entry merging remains exclusively on clients via `merge.plan`.
- **Pure and deterministic protocol crate:** `crates/sync_protocol` performs no filesystem I/O, networking, clock reads, randomness, logging, or global mutable state. Identical inputs always produce byte-for-byte identical outputs.
- **No secret/input reflection in errors:** Static error descriptions in `ProtocolError` and server `Error.message` values must never echo raw vault bytes, untrusted paths, or sensitive data.
- **Plain SFTP fallback:** Standard SSH/SFTP servers without `keepasswm-syncd` remain supported separately by clients.

---

## 2. Protocol Constants & Limits

| Constant | Value | Meaning |
| :--- | :--- | :--- |
| `PROTOCOL_NAME` | `"kpwm-sync-v1"` | Wire protocol identifier. |
| `PROTOCOL_VERSION` | `1` (`u32`) | Supported v1 protocol version integer. |
| `MAX_HEADER_BYTES` | `16_384` (16 KiB) | Maximum wire length of any JSON header line in bytes, **inclusive** of the single terminating `\n` (`0x0A`). |
| `MIN_KDBX_BYTES` | `12` (`u64`) | Minimum accepted `.kdbx` binary body size (4-byte primary signature + 4-byte secondary signature + 4-byte format version). |
| `MAX_VAULT_BYTES` | `67_108_864` (64 MiB, `u64`) | Maximum accepted `.kdbx` binary body size. |
| `MAX_VAULT_NAME_BYTES` | `128` | Maximum byte length of a `VaultName`. |
| `MAX_SERVER_VERSION_BYTES` | `64` | Maximum byte length of `HelloOk.server_version`. |
| `MAX_FEATURES` | `32` | Maximum number of feature identifiers in `HelloOk.features`. |
| `MAX_FEATURE_NAME_BYTES` | `64` | Maximum byte length of each feature identifier in `HelloOk.features`. |
| `MAX_ERROR_MESSAGE_BYTES` | `256` | Maximum printable ASCII byte length of `Error.message`. |

---

## 3. Wire Framing & Stream Resynchronization Rules

Every message on the stdin/stdout stream is a **frame** consisting of:

1. **Header line:** A single UTF-8 JSON object followed by exactly one ASCII Line Feed byte `\n` (`0x0A`).
   - Total wire header line length (including the trailing `\n`) MUST satisfy `1 <= len <= MAX_HEADER_BYTES` (`16_384` bytes).
   - The payload bytes preceding the terminating `\n` MUST be non-empty valid UTF-8 and MUST NOT contain any ASCII control byte (`0x00..=0x1F` or `0x7F`). In particular:
     - Embedded `\n` (`0x0A`), bare `\r` (`0x0D`), CRLF (`\r\n`), NUL (`0x00`), tab (`0x09`), and DEL (`0x7F`) are strictly rejected.
     - Standard ASCII space (`0x20`) is permitted as JSON structural whitespace.
     - A leading UTF-8 BOM (`0xEF 0xBB 0xBF`) is rejected.
   - The payload MUST be a single JSON object (`{ ... }`) with:
     - No trailing tokens after the closing `}`.
     - No duplicate JSON object keys at any nesting depth (evaluated after JSON string unescaping, so `{"op":"ping","\u006fp":"ping","id":1}` is rejected).
     - No JSON floating-point numbers anywhere in the header.
     - No positional JSON arrays where JSON objects are expected.
     - No unknown fields (`deny_unknown_fields`).
2. **Optional binary body:**
   - Frames carrying vault ciphertext — specifically client `put` requests and server `get` (`GetOk`) responses — include `"body_bytes"` (an integer in `[MIN_KDBX_BYTES, MAX_VAULT_BYTES]`), followed immediately on the byte stream by **exact `body_bytes` raw binary bytes** with **zero trailing delimiter**.
   - All other frames have no binary body.

### Stream Desynchronization Safety (Mandatory)
- If the server rejects a client `put` request on **any** error **before** reading its `body_bytes` payload (including `header_too_large`, `invalid_framing`, `bad_request`, `too_large`, `invalid_kdbx` for `body_bytes < MIN_KDBX_BYTES`, or `invalid_vault_name` on a `put` header), or encounters a truncated body / EOF before `body_bytes` bytes arrive, the server MUST emit its error frame (if framing allows) and **immediately close the connection**. It MUST NEVER continue reading from the stream, because unread binary vault bytes would otherwise be misinterpreted as subsequent JSON header lines.
- Similarly, if a client receives a malformed `GetOk` header or EOF before `body_bytes` raw bytes arrive, the client MUST abort the operation and close the SSH session.

---

## 4. Strong Validated Domain Types

### 4.1 `VaultName`
A vault filename identifying a single `.kdbx` file in the server's flat vault directory:

- Length: `1..=128` ASCII bytes (effectively `6..=128` due to prefix + `.kdbx` suffix).
- Pattern: `^[A-Za-z0-9][A-Za-z0-9._-]*\.kdbx$` (case-sensitive `.kdbx` suffix).
- MUST NOT contain `".."` anywhere (e.g., `a..b.kdbx` and `a..kdbx` are rejected).
- Because the first character MUST be `[A-Za-z0-9]` and only `[A-Za-z0-9._-]` are permitted, path separators (`/`, `\`), leading dots (`.backups/`, `.keepasswm-syncd.lock`, `.hidden.kdbx`), whitespace, NUL, control characters, and non-ASCII bytes are permanently unreachable.

### 4.2 `VaultHash`
- Canonical 64-character lowercase ASCII hexadecimal encoding (`^[0-9a-f]{64}$`) of the 32-byte SHA-256 digest of the **encrypted** `.kdbx` file bytes.
- Uppercase hex, wrong length, prefixes (`0x`), and non-hex characters are rejected.

### 4.3 `RequestId`
- Client-chosen unsigned 64-bit integer (`u64`) echoed verbatim in the server's response.
- Unsolicited server push events (`changed`, `heartbeat`) omit `"id"`.
- **Cross-platform interoperability note:** JSON parsers backed by IEEE-754 double-precision numbers (such as Qt `QJsonDocument` in KeePassWM Desktop) represent integers losslessly up to `2^53 - 1` (`9_007_199_254_740_991`). Clients SHOULD generate sequential `RequestId` values starting from `1` within `0..=9_007_199_254_740_991`, while the wire schema and Rust crate accept the full `u64` range `0..=18_446_744_073_709_551_615`.

### 4.4 `BodyBytes`
- Non-negative 64-bit integer byte count constrained to `[MIN_KDBX_BYTES, MAX_VAULT_BYTES]` (`12..=67_108_864`).
- Values `< 12` fail with `BodyTooSmall`; values `> 67_108_864` fail with `BodyTooLarge`.

### 4.5 `VaultStat`
Wire JSON object carrying a vault's presence and metadata:

```json
{
  "exists": true,
  "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "size": 4096,
  "mtime": 1766700000
}
```

or when the vault does not exist on the server:

```json
{
  "exists": false,
  "sha256": null,
  "size": 0,
  "mtime": 0
}
```

- All four keys (`exists`, `sha256`, `size`, `mtime`) MUST be explicitly present (`sha256` MUST be `null` when missing, never omitted).
- **Consistency invariant (mandatory on both parse and encode):**
  - If `exists == false`: `sha256` MUST be `null`, `size` MUST be `0`, and `mtime` MUST be `0`.
  - If `exists == true`: `sha256` MUST be a valid 64-character lowercase hex `VaultHash` (`size` is a `u64` byte count; `mtime` is whole UTC Unix epoch seconds `i64`).

### 4.6 KDBX Magic Header Validation (`validate_kdbx_header`)
Before committing a `put` body (and when verifying a `get` body), implementations validate the leading bytes of the encrypted `.kdbx` payload:

- `bytes.len() >= 12` (`MIN_KDBX_BYTES`)
- Bytes `0..4` equal the KeePass primary signature `[0x03, 0xD9, 0xA2, 0x9A]`.
- Bytes `4..8` equal a valid KDBX secondary signature:
  - `[0x67, 0xFB, 0x4B, 0xB5]` (KDBX 3 / KDBX 4 release format), OR
  - `[0x66, 0xFB, 0x4B, 0xB5]` (KDBX 2 pre-release format).
- Bytes `8..12` are present (4-byte little-endian format version).
- Empty, truncated (`< 12` bytes), KeePass 1.x `.kdb` (`[0x65, 0xFB, 0x4B, 0xB5]`), and arbitrary non-KDBX files are rejected with `InvalidKdbxHeader` (`ErrorCode::InvalidKdbx`).

---

## 5. Client Requests (`ClientRequest`)

Every client request header is a JSON object containing `"op"` (string) and `"id"` (`RequestId`), plus operation-specific fields. Unknown fields are rejected.

### 5.1 `hello`
Negotiates protocol version at session start.

```json
{"op":"hello","id":1,"v":1}
```

- `v`: unsigned 32-bit protocol version (`u32`). The parser accepts any valid `u32` so the server can detect an unsupported version (any `v != 1`) and reply with `ErrorCode::UnsupportedVersion`.

### 5.2 `ping`
Liveness check.

```json
{"op":"ping","id":2}
```

### 5.3 `stat`
Queries vault existence, ciphertext SHA-256, byte size, and mtime without transferring ciphertext.

```json
{"op":"stat","id":3,"vault":"personal.kdbx"}
```

### 5.4 `get`
Downloads the latest encrypted `.kdbx` file.

```json
{"op":"get","id":4,"vault":"personal.kdbx"}
```

### 5.5 `put`
Atomic compare-and-swap vault upload.

```json
{"op":"put","id":5,"vault":"personal.kdbx","expected_sha256":"<64-lowercase-hex>","body_bytes":4096}
```

or for initial vault creation (asserting the vault does not yet exist on the server):

```json
{"op":"put","id":5,"vault":"personal.kdbx","expected_sha256":null,"body_bytes":4096}
```

- `"expected_sha256"` MUST be explicitly present — either a valid `VaultHash` string or JSON `null` — and MUST NEVER be omitted.
- `"body_bytes"` MUST be in `[MIN_KDBX_BYTES, MAX_VAULT_BYTES]`, followed immediately by exact `body_bytes` raw bytes with no trailing delimiter.
- **Server semantics:** Acquire exclusive lock, verify current vault SHA-256 equals `expected_sha256` (`None` requires the vault not to exist), verify exact `body_bytes` received and `validate_kdbx_header`, atomically replace the vault (`fsync` + `rename`) and rotate encrypted backup snapshot, then return `StatOk` with the new `VaultStat` — or return `Error` with `error: "conflict"` and `current: <current VaultStat>` without modifying the vault.

### 5.6 `subscribe`
Subscribes the current SSH session to unsolicited `changed` push events for `vault`, returning the current `VaultStat` in `StatOk`.

```json
{"op":"subscribe","id":6,"vault":"personal.kdbx"}
```

### 5.7 `unsubscribe`
Stops `changed` push events for `vault`.

```json
{"op":"unsubscribe","id":7,"vault":"personal.kdbx"}
```

---

## 6. Server Messages (`ServerMessage`)

Every server header line is either:
- A **response** carrying `"id"` (`RequestId` or `null` on unparseable-request errors) and `"ok"` (`bool`), NEVER `"event"`, OR
- An **unsolicited push event** carrying `"event"` (string), NEVER `"id"` or `"ok"`.

### 6.1 Successful Responses (`"ok": true`)

Every `"ok": true` response carries a `"type"` discriminator so any server line can be decoded statelessly and unambiguously:

#### `HelloOk` (`type: "hello"`)
```json
{"id":1,"ok":true,"type":"hello","v":1,"server_version":"keepasswm-syncd/0.1.0","max_vault_bytes":67108864,"features":["subscribe"]}
```

- `v`: MUST equal `PROTOCOL_VERSION` (`1`).
- `server_version`: `1..=64` printable ASCII bytes (`0x20..=0x7E`), no leading or trailing space.
- `max_vault_bytes`: integer in `[MIN_KDBX_BYTES, MAX_VAULT_BYTES]`.
- `features`: array of `0..=32` unique feature strings, each `1..=64` ASCII bytes matching `^[a-z0-9][a-z0-9._-]*$`.

#### `Pong` (`type: "pong"`)
```json
{"id":2,"ok":true,"type":"pong"}
```

#### `StatOk` (`type: "stat"`)
Used for successful `stat`, `put`, and `subscribe` responses.

```json
{"id":3,"ok":true,"type":"stat","stat":{"exists":true,"sha256":"<64-lowercase-hex>","size":4096,"mtime":1766700000}}
```

#### `UnsubscribeOk` (`type: "unsubscribe"`)
```json
{"id":7,"ok":true,"type":"unsubscribe"}
```

#### `GetOk` (`type: "get"`)
Immediately followed by exact `body_bytes` raw encrypted `.kdbx` bytes with zero trailing delimiter.

```json
{"id":4,"ok":true,"type":"get","sha256":"<64-lowercase-hex>","size":4096,"mtime":1766700000,"body_bytes":4096}
```

- `body_bytes` MUST be in `[MIN_KDBX_BYTES, MAX_VAULT_BYTES]`.
- `size` MUST equal `body_bytes` (in v1, `get` always transfers the complete vault file).

### 6.2 Error Responses (`"ok": false`)

```json
{"id":4,"ok":false,"error":"not_found","message":"vault does not exist"}
```

When the server could not parse a client request ID (for example, malformed JSON):

```json
{"id":null,"ok":false,"error":"bad_request","message":"malformed request header"}
```

When a `put` compare-and-swap fails (`error: "conflict"`):

```json
{"id":5,"ok":false,"error":"conflict","message":"vault hash mismatch","current":{"exists":true,"sha256":"<64-lowercase-hex>","size":4096,"mtime":1766700000}}
```

- `"id"` MUST be explicitly present (`RequestId` integer or `null`, never omitted).
- `"ok"` MUST be `false`.
- `"type"` and `"event"` MUST NOT be present.
- `"error"` MUST be one of the 8 `ErrorCode` values below.
- `"message"` MUST be `1..=256` printable ASCII bytes (`0x20..=0x7E`), with no leading or trailing space (preventing empty/blank messages, control characters, Unicode bidi overrides, and Unicode line separators), and MUST NEVER contain vault secrets or raw binary data.
- `"current"` MUST be present (a valid `VaultStat` object) if and only if `"error"` is `"conflict"`. On all other error codes, `"current"` MUST be omitted.

#### `ErrorCode` Catalog (`snake_case`)

| Code | Meaning |
| :--- | :--- |
| `bad_request` | Malformed framing, UTF-8, JSON, duplicate keys, unknown op/fields, or schema violation. |
| `unsupported_version` | Client requested an unsupported protocol version in `hello`. |
| `invalid_vault_name` | Vault name failed `VaultName` validation. |
| `not_found` | Requested vault does not exist (e.g., on `get`). |
| `too_large` | Vault or `body_bytes` exceeded `MAX_VAULT_BYTES` (or server's `max_vault_bytes`). |
| `invalid_kdbx` | Uploaded payload was smaller than `MIN_KDBX_BYTES` or failed `validate_kdbx_header`. |
| `conflict` | `put` `expected_sha256` did not match the server's current vault state (`current` carries the winning `VaultStat`). |
| `internal_error` | Unexpected server I/O or lock error (never leaks internal paths or details). |

### 6.3 Unsolicited Push Events (`"event"`)

#### `Changed` (`event: "changed"`)
Sent to subscribed sessions when another device updates (or removes) the watched vault.

```json
{"event":"changed","vault":"personal.kdbx","stat":{"exists":true,"sha256":"<64-lowercase-hex>","size":4096,"mtime":1766700000}}
```

#### `Heartbeat` (`event: "heartbeat"`)
Periodic keepalive so clients detect dead SSH tunnels cleanly.

```json
{"event":"heartbeat"}
```

---

## 7. Shared Test Case File Format (`cases/sync-protocol/`)

Shared cross-platform wire vectors live under `cases/sync-protocol/` and are validated by `scripts/dev/validate-cases.py` and executed by Rust (`crates/sync_protocol/tests/shared_cases.rs`), C++ (Desktop), and C# (Android):

| Kind | Schema |
| :--- | :--- |
| `valid_client_requests` | `{ id, description, protocol, kind, vectors: [{ id, description, wire_line, canonical_line, expected_op, expected_id, expected_body_bytes }] }` — every `wire_line` (ending in `\n`) MUST parse cleanly and re-encode to `canonical_line` (which parses back to the identical `ClientRequest`). |
| `valid_server_messages` | `{ id, description, protocol, kind, vectors: [{ id, description, wire_line, canonical_line, expected_kind, expected_id, expected_body_bytes }] }` — every `wire_line` (ending in `\n`) MUST parse cleanly and re-encode to `canonical_line` (which parses back to the identical `ServerMessage`). |
| `invalid_vault_names` | `{ id, description, protocol, kind, vectors: [{ id, description, value }] }` — every `value` MUST be rejected by `VaultName::parse`. |
| `invalid_hashes` | `{ id, description, protocol, kind, vectors: [{ id, description, value }] }` — every `value` MUST be rejected by `VaultHash::parse_hex`. |
| `invalid_client_frames` | `{ id, description, protocol, kind, vectors: [{ id, description, (wire_line \| wire_hex \| padded_line), expected_error }] }` — every frame MUST be rejected by `parse_client_request_line` with `expected_error`. |
| `invalid_server_frames` | `{ id, description, protocol, kind, vectors: [{ id, description, (wire_line \| wire_hex \| padded_line), expected_error }] }` — every frame MUST be rejected by `parse_server_message_line` with `expected_error`. |
| `kdbx_headers` | `{ id, description, protocol, kind, vectors: [{ id, description, bytes_hex, valid }] }` — every byte sequence MUST be accepted (`valid: true`) or rejected (`valid: false`) by `validate_kdbx_header`. |

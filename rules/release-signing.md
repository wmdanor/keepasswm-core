# KeePassWM Agile Multi-Signature Release Signing Specification

- **Document:** Agile Multi-Signature Release Signing Specification (`release-signing`)
- **Specification version:** `1` (`SIGNING_SPEC_VERSION = 1`)
- **Standards basis:**
  - **TUF v1.0.37** (The Update Framework) + **TAP 21** (Post-quantum signature scheme identifiers)
  - **NIST FIPS 204** (`ML-DSA-87`, lattice-based signatures) & **NIST FIPS 205** (`SLH-DSA-SHAKE-256s`, stateless hash-based signatures)
  - **RFC 9980** (OpenPGP v6 Post-Quantum Cryptography, via Sequoia PGP)
  - **Sigstore Rekor** / GitHub Immutable Artifact Attestations & **RFC 3161** Trusted Timestamps
- **Applies to:** Release signing and update verification across all KeePassWM repositories (`keepasswm-core`, `keepasswm-desktop`, `keepasswm-android`, `keepasswm-extension`, and `keepasswm-server` / `keepasswm-syncd`).
- **Companion policy:** [`rules/crypto-policy.md`](crypto-policy.md) (KeePassWM Ecosystem Cryptographic Policy v1).

---

## 1. Design Goals & Non-Custom Standards Principle

KeePassWM release signing is built strictly on **established, peer-reviewed standards** (TUF v1.0.37, TAP 21, FIPS 204, FIPS 205, RFC 9980, Rekor/GitHub Attestations, and RFC 3161). **It is NOT a custom cryptographic protocol.**

### Threat Model & Security Guarantees
The architecture MUST defend against all of the following threats simultaneously:

| Threat | Mitigation in This Specification |
| :--- | :--- |
| **Arbitrary artifact forgery** (compromised CDN, mirror, or GitHub release asset tampering) | End-to-end cryptographic signature verification from pinned Offline Root down to exact artifact `SHA-256` and byte length before installation. |
| **Single PQ family cryptanalytic break** (e.g., future break in lattice-based cryptography) | **Mandatory dual-family multi-signature** requiring valid signatures from **both** a lattice-based key (`ML-DSA-87`) **and** a hash-based key (`SLH-DSA-SHAKE-256s`) on every signed role. |
| **Operational CI key compromise** | Strict online/offline trust separation: CI holds only rotatable operational keys in branch-restricted GitHub Environments, never Offline Root keys. Offline Root revokes and replaces compromised operational keys without requiring an emergency app update. |
| **Channel confusion / preview-to-stable escalation** | Completely isolated `stable` and `preview` TUF channel repositories with disjoint genesis roots, disjoint operational keys, branch-restricted GitHub Environments (`release` vs `preview`), and explicit path/channel metadata checks. |
| **Freeze attacks** (withholding newer security releases indefinitely) | Short-lived `timestamp.json` and `snapshot.json` expiry timestamps verified against caller-supplied UTC time. |
| **Rollback & downgrade attacks** (serving an older legitimately signed vulnerable release) | Monotonic TUF metadata `version` numbers persisted locally, plus per-platform monotonic version / `versionCode` floor checks against the currently installed build. |
| **Mix-and-match attacks** (combining valid metadata from different release states) | `snapshot.json` binds exact versions and SHA-256 digests of all `targets` metadata (`consistent_snapshot: true`). |
| **Post-compromise backdating & equivocation** | Append-only transparency logging (Sigstore Rekor / GitHub immutable attestations) and/or RFC 3161 trusted timestamps, plus detached RFC 9980 OpenPGP v6 release and Git tag signatures for independent human verification. |

---

## 2. Role & Trust-Separation Architecture

KeePassWM separates **long-term trust** (offline, human-controlled) from **day-to-day release operations** (online, environment-restricted CI) using standard TUF v1.0.37 roles, replicated across two fully isolated channel repositories (`stable` and `preview`).

### 2.1 Mandatory Dual-Family Multi-Signature Invariant

Every KeePassWM TUF role (`root`, `targets`, `snapshot`, `timestamp`, and any future delegated targets role) MUST satisfy **mandatory dual-family post-quantum multi-signature**:

1. **Two independent mathematical families required:** Every signed metadata file MUST carry valid signatures from **BOTH**:
   - **Family A (Lattice — FIPS 204):** `ML-DSA-87` (`keytype: "ml-dsa-87"`, `scheme: "ml-dsa-87"`), **AND**
   - **Family B (Stateless Hash-Based — FIPS 205):** `SLH-DSA-SHAKE-256s` (`keytype: "slh-dsa-shake-256s"`, `scheme: "slh-dsa-shake-256s"`).
2. **TUF threshold + distinct-family enforcement (NEVER "1 of 2", NEVER same-family):**
   - Each role's TUF key list contains one key per required family (`keyids: [keyid_mldsa87, keyid_slhdsa256s]`) with `threshold: 2`.
   - Policy v1 keeps top-level `targets` simple and does **not** use multi-role (TAP 3) delegations; v1 verifiers MUST reject unexpected `delegations` blocks in `targets.json`. If delegations are enabled in a future specification version, every delegated targets role MUST itself satisfy the mandatory dual-family invariant (`threshold >= 2` covering `>= 1` valid `Lattice` key and `>= 1` valid `HashBased` key) and verifiers MUST enforce TUF v1.0.37 §5.5.5 (no delegated targets entry previously listed in cached `snapshot.meta` may disappear in a newer `snapshot.json`).
   - Any metadata file whose `signatures` array contains duplicate `keyid` entries MUST be **hard-rejected** (stricter than generic TUF v1.0.37 deduplication, eliminating parser differentials and signature-list malleability).
   - In addition to standard TUF `threshold` verification (`valid_unique_keys >= role.threshold` with `role.threshold >= 2`), the KeePassWM verifier MUST enforce a **hard dual-family policy invariant**: the verified signing keys for the role MUST cover **at least two distinct policy-allowed PQ families** (`>= 1` valid `Lattice` signature AND `>= 1` valid `HashBased` signature).
   - Consequently:
     - **1 of 2** valid signatures (`ML-DSA-87` alone OR `SLH-DSA-SHAKE-256s` alone) -> **REJECT**.
     - **2 of 2** valid signatures from the **same** family (e.g., two different `ML-DSA-87` keys) -> **REJECT**.
     - **Duplicate `keyid`** entries anywhere in `signatures` -> **REJECT**.
     - **1 `ML-DSA-87` + 1 `SLH-DSA-SHAKE-256s`** (both valid, unique `keyid`s, and authorized by the role) -> **ACCEPT**.

### 2.2 Role Definitions & Key Custody

| TUF Role | Storage & Trust Boundary | Key Families & Threshold | Typical Expiry | Responsibilities |
| :--- | :--- | :--- | :--- | :--- |
| **Offline Root (`root.json`)** | Generated offline; private keys stored **exclusively** in the maintainer's encrypted KeePassWM vault plus an encrypted offline backup. **NEVER** stored in GitHub Actions, CI secrets, or build runners. | `1 x ML-DSA-87` + `1 x SLH-DSA-SHAKE-256s` (`threshold: 2`, dual-family required) | **1–2 years** (proactively rotated >= 90 days before expiry) | Root of trust. Signs `root(N).json` and delegates public keys and thresholds for `targets`, `snapshot`, and `timestamp`. Performs operational key revocation/rotation without shipping an app update. |
| **Operational Targets (`targets.json`)** | Stored strictly in branch-restricted GitHub Environments: **`release`** environment for `stable` (protected `modern-ui` / `main` & release tags only), **`preview`** environment for `preview` (trusted signing workflow only; never executes untrusted PR code). | `1 x ML-DSA-87` + `1 x SLH-DSA-SHAKE-256s` (`threshold: 2`, dual-family required) | **90–180 days** | Top-level targets role in v1 (no TAP 3 delegations). Signs exact release artifact paths, byte lengths, `SHA-256` hashes, and custom platform/channel/monotonic-version metadata. Rotatable cleanly by Offline Root. |
| **Snapshot (`snapshot.json`)** | Same channel-restricted GitHub Environment as its channel (`release` for `stable`, `preview` for `preview`). | `1 x ML-DSA-87` + `1 x SLH-DSA-SHAKE-256s` (`threshold: 2`, dual-family required) | **14 days** *(refreshed on every release and via scheduled refresh job)* | Lists exact `version` (and `hashes.sha256` + `length`) of `targets.json` (and any future delegated targets metadata), preventing mix-and-match attacks. |
| **Timestamp (`timestamp.json`)** | Same channel-restricted GitHub Environment as its channel (`release` for `stable`, `preview` for `preview`). | `1 x ML-DSA-87` + `1 x SLH-DSA-SHAKE-256s` (`threshold: 2`, dual-family required) | **7 days** *(max ceiling 14 days; refreshed on every release and via scheduled refresh job)* | Short-lived freshness indicator pointing to the current `snapshot.json` version, length, and `SHA-256` digest, preventing freeze and rollback attacks. |

### 2.3 Channel Isolation (`stable` vs `preview`)

To ensure a compromise of the `preview` signing environment can **never** tamper with, freeze, or roll back `stable` users:

1. **`stable` and `preview` are distinct TUF repository trees** (`tuf/stable/` and `tuf/preview/`), each anchored by its own pinned genesis `1.root.json` and delegating **disjoint** `targets`, `snapshot`, and `timestamp` keypairs stored in the **`release`** vs **`preview`** GitHub Environments respectively.
2. **Explicit path and channel binding:** Every target path is channel-namespaced (`stable/<repo>/<version>/<artifact>` vs `preview/<repo>/<pr-or-ref>/<artifact>`) and carries `custom.channel` (`"stable"` or `"preview"`).
3. **Strict client pinning:**
   - Standard production builds pin **only** the `stable` genesis `1.root.json` and reject any target whose path prefix or `custom.channel` is not `"stable"`.
   - Opt-in preview builds (or explicit preview check flows) select the `preview` trust anchor and enforce `custom.channel == "preview"`.
4. **No PR code execution with signing secrets:** Consistent with KeePassWM's existing signing workflow boundary (such as Android `modern-ui-sign.yml`), workflows with access to `release` or `preview` environment signing keys MUST NEVER check out or execute untrusted pull-request code.

---

## 3. Cryptographic Agility & Metadata Schema

### 3.1 Scheme Identifiers & Verifier Dispatch (TAP 21 Aligned)

Every TUF key object declares explicit `keytype` and `scheme` fields so verifiers dispatch strictly through an allowlisted scheme table:

| `keytype` | `scheme` | Standard | Algorithm Family | Public Key Encoding (`keyval.public`) | Status (Policy v1) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `"ml-dsa-87"` | `"ml-dsa-87"` | NIST FIPS 204 (pure ML-DSA-87, empty context `""` per TAP 21) | `Lattice` | Lowercase ASCII hex of raw 2,592-byte FIPS 204 public key | **Required (Family A)** |
| `"slh-dsa-shake-256s"` | `"slh-dsa-shake-256s"` | NIST FIPS 205 (pure SLH-DSA-SHAKE-256s, empty context `""`) | `HashBased` | Lowercase ASCII hex of raw 64-byte FIPS 205 public key | **Required (Family B)** |

- **Key ID (`keyid`):** Lowercase 64-character hex `SHA-256` digest of the TUF canonical JSON representation of the key object `{"keytype":..., "keyval":{"public":...}, "scheme":...}` (TUF v1.0.37 §4.2). Verifiers MUST recompute `sha256(canonical_json(key_obj))` for every key in Root (and any future delegated metadata) and hard-reject any key whose map key does not match its computed digest.
- **Signature encoding (`sig`):** Lowercase ASCII hex of the raw FIPS 204 (4,627 bytes) or FIPS 205 (29,792 bytes) signature bytes computed over the TUF canonical JSON bytes of the `"signed"` object.
- **Fail-closed agility:** Unknown `keytype` or `scheme` values MUST be ignored when counting valid signatures (never causing a crash, never counting toward threshold or family coverage) so future schemes can be introduced in `root.json` during staggered rollouts without breaking older verifiers once threshold/family rules are met—while unapproved/deprecated schemes in the disallow list are hard-rejected.
- **Zero wire-format redesign on algorithm evolution:** Adding a future PQ family (for example, FIPS 206 `FN-DSA` or a future NIST standard) or retiring an older scheme requires only:
  1. Shipping a normal client update that adds the new `scheme` string and its `algorithm_family` to the verifier's dispatch table, and
  2. Issuing an Offline Root rotation `root(N+1).json` introducing the new key (and later retiring the old key).

### 3.2 Canonical Target Custom Metadata (`targets.json`)

Each entry under `targets` MUST include exact `length`, `hashes.sha256` (64 lowercase hex), and structured `custom` fields enabling anti-downgrade and platform-matching checks:

```json
{
  "hashes": {
    "sha256": "<64-lowercase-hex>"
  },
  "length": 48123456,
  "custom": {
    "channel": "stable",
    "repo": "keepasswm-desktop",
    "platform": "linux-x86_64",
    "artifact_kind": "appimage",
    "version": "2.8.0-wm.12",
    "monotonic_build": 12,
    "min_updater_version": "2.8.0-wm.10",
    "android_package_id": null,
    "android_version_code": null
  }
}
```

Platform-specific monotonic build and updater-compatibility enforcement:
- **Android:** `custom.android_package_id` MUST match the installed package ID (`io.github.wmdanor.keepasswm` or `io.github.wmdanor.keepasswm_nonet`), and `custom.android_version_code` MUST be strictly greater than (`>`) the installed `PackageInfo.LongVersionCode` (preventing cross-variant substitution and rollback).
- **Desktop / Sync Server / Extension:** `custom.repo`, `custom.platform`, and `custom.artifact_kind` MUST match the host target, and `custom.monotonic_build` (backed by SemVer comparison on `custom.version`) MUST be strictly greater than (`>`) the currently installed build for updates (or `>=` strictly when performing an explicit offline re-verification of an installed release).
- **Minimum updater version (`custom.min_updater_version`):** Optional SemVer string (or `null` when unconstrained). If present and non-null, the verifier MUST parse it strictly as SemVer (hard-rejecting malformed values) and compare the currently running app/updater version against `custom.min_updater_version`. If `installed_version < custom.min_updater_version`, the verifier MUST refuse automatic installation and return an explicit **`ManualUpdateRequired`** status (with the required minimum version so the UI can direct the user to a manual update) rather than silently ignoring the field.

---

## 4. Canonical Serialization & Deterministic Verification Order

### 4.1 Canonical Serialization (TUF / OLPC Canonical JSON)

All TUF metadata (`root`, `timestamp`, `snapshot`, `targets`) MUST follow TUF v1.0.37 / OLPC Canonical JSON:
- UTF-8 encoding with no BOM.
- JSON object keys sorted lexicographically by Unicode code point (all TUF keys are ASCII).
- No insignificant whitespace (`:` and `,` have no surrounding spaces; no trailing newline inside the signed byte sequence).
- **Strict parser requirements (`keepasswm-core`):**
  - Reject duplicate JSON object keys.
  - Reject floating-point numbers anywhere in signed metadata.
  - Reject unknown top-level envelope fields (outside `signed` and `signatures`) and enforce strict bounded metadata file sizes (`MAX_ROOT_BYTES = 256 KiB`, `MAX_TIMESTAMP_BYTES = 128 KiB`, `MAX_SNAPSHOT_BYTES = 256 KiB`, `MAX_TARGETS_BYTES = 512 KiB`) before parsing.
  - Reject missing or mismatched `spec_version` (major version MUST equal `1`) and mismatched `_type`.
  - Caller MUST pass explicit UTC wall-clock time (`now_utc: UnixSeconds`); the pure verifier MUST NEVER read the system clock directly.

### 4.2 Exact Verification Order (Strictly Before Touching Any Binary)

Every client updater MUST execute the following steps in **exact order** and abort immediately on any error **before** unpacking, moving, registering, or executing any downloaded artifact:

1. **Load trusted Root anchor & validate genesis-digest cache binding:**
   - Every client binary compiles in its channel's pinned genesis `1.root.json` and its exact `SHA-256` digest (`embedded_genesis_sha256`), and MAY additionally embed a newer verified root snapshot on the same genesis chain (`embedded_root`).
   - The client MUST store the active `genesis_sha256` alongside its cached TUF metadata (`root`, `timestamp`, `snapshot`, `targets`) in the local TUF state directory.
   - Before verification, compare the cached `genesis_sha256` against the binary's compiled-in `embedded_genesis_sha256` using constant-time digest comparison:
     - **If the cached `genesis_sha256` differs from or is missing compared to `embedded_genesis_sha256`** (for example, after an emergency full-root replacement under Section 6.3 Subcase C2): **atomically wipe** all cached `root`, `timestamp`, `snapshot`, and `targets` metadata and bootstrap cleanly from the new compiled-in genesis `1.root.json` (atomically persisting it together with `embedded_genesis_sha256`).
     - **If on the same genesis chain (`cached_genesis_sha256 == embedded_genesis_sha256`):** select the higher verified root version `K = max(cached_root.version, embedded_root.version)`. When the binary embeds a newer verified root version than the local cache, adopt `embedded_root`, clear cached `timestamp` and `snapshot` metadata if either role's `keyids` or `threshold` changed between `cached_root` and `embedded_root` (TUF v1.0.37 §5.3.11), and atomically persist the advanced root state alongside `embedded_genesis_sha256`.
   - Verify `keyid == sha256(canonical_json(key_obj))` for every key entry in `root(K).signed.keys` (hard-rejecting any mismatch).
2. **Update Root chain sequentially (`K+1 .. N`):**
   - Fetch `<i>.root.json` sequentially for `i = K+1, K+2, ...` until the repository returns 404 (capped at `MAX_ROOT_ROTATIONS = 32` per update cycle to prevent infinite loops).
   - For each `root(i)`:
     - Verify `root(i).signed._type == "root"` and `root(i).signed.version == i`.
     - Verify `keyid == sha256(canonical_json(key_obj))` for every key entry in `root(i).signed.keys`.
     - Hard-reject any duplicate `keyid` in `root(i).signatures` (Section 2.1).
     - Verify **both** TUF threshold AND mandatory dual-family PQ invariant (`ML-DSA-87` + `SLH-DSA-SHAKE-256s`) under **`root(i-1)`'s `root` role**.
     - Verify **both** TUF threshold AND mandatory dual-family PQ invariant (`ML-DSA-87` + `SLH-DSA-SHAKE-256s`) under **`root(i)`'s `root` role**.
     - Verify `consistent_snapshot == true`.
     - Atomically persist verified `root(i)` (alongside the bound `embedded_genesis_sha256`) to the client's local TUF state directory immediately upon verification (TUF v1.0.37 §5.3.9). *(Intermediate historical roots `root(i)` with `i < N` are allowed to be expired so long-offline clients can walk the chain; final expiry is enforced on `root(N)` below.)*
   - **Verify final Root expiry (executes outside the rotation loop, even when `N == K` with zero rotations):** Verify `root(N).signed.expires > now_utc` (TUF v1.0.37 §5.3.10) and abort immediately if expired.
   - **Invalidate rotated operational caches:** If either the `keyids` **or** the `threshold` for the `timestamp` or `snapshot` role changed during Root rotation (between `root(K)` and `root(N)`), atomically clear cached `timestamp` and `snapshot` metadata (TUF v1.0.37 §5.3.11).
3. **Verify & persist Timestamp (`timestamp.json`):**
   - Verify `_type == "timestamp"` and hard-reject any duplicate `keyid` in `signatures`.
   - Verify TUF threshold + mandatory dual-family PQ invariant under `root(N)`'s `timestamp` role.
   - Verify `timestamp.version >= cached_timestamp.version` (reject rollback).
   - Verify `timestamp.meta["snapshot.json"]` is present and includes explicit `version`, `length`, and `hashes.sha256` (mandatory in KeePassWM's strict TUF profile, stricter than generic TUF where `length`/`hashes` are optional), and verify `timestamp.meta["snapshot.json"].version >= cached_snapshot.version` (reject snapshot rollback).
   - Verify `timestamp.expires > now_utc` (reject freeze).
   - Atomically persist verified `timestamp.json` to the client's local TUF state directory immediately upon verification (TUF v1.0.37 §5.4.5).
4. **Verify & persist Snapshot (`<S>.snapshot.json`):**
   - Fetch snapshot version `S = timestamp.meta["snapshot.json"].version`.
   - Verify downloaded byte length and `SHA-256` match `timestamp.meta["snapshot.json"]` (constant-time digest comparison).
   - Verify `_type == "snapshot"`, `snapshot.version == S`, and hard-reject any duplicate `keyid` in `signatures`.
   - Verify TUF threshold + mandatory dual-family PQ invariant under `root(N)`'s `snapshot` role.
   - Verify `snapshot.meta["targets.json"]` includes explicit `version`, `length`, and `hashes.sha256`, and that its `version` is `>=` the cached `targets.json` version. *(Policy v1 uses top-level `targets.json` only; if delegated targets roles are enabled in a future spec version, verifiers MUST additionally enforce TUF v1.0.37 §5.5.5 so no delegated targets entry present in cached `snapshot.meta` disappears and every entry's version is monotonic `>=` cached.)*
   - Verify `snapshot.expires > now_utc`.
   - Atomically persist verified `snapshot.json` to the client's local TUF state directory immediately upon verification (TUF v1.0.37 §5.5.7).
5. **Verify & persist Targets (`<T>.targets.json`):**
   - Fetch targets version `T = snapshot.meta["targets.json"].version`.
   - Verify byte length and `SHA-256` match `snapshot.meta["targets.json"]` (constant-time comparison).
   - Verify `_type == "targets"`, `targets.version == T`, and hard-reject any duplicate `keyid` in `signatures`.
   - In Policy v1, reject unexpected `delegations` blocks in `targets.json`. *(If delegations are enabled in a future spec version, verify `keyid == sha256(canonical_json(key_obj))` for every delegated key and enforce mandatory dual-family `threshold >= 2` on every delegated role.)*
   - Verify TUF threshold + mandatory dual-family PQ invariant under `root(N)`'s `targets` role.
   - Verify `targets.expires > now_utc`.
   - Atomically persist verified `targets.json` to the client's local TUF state directory immediately upon verification (TUF v1.0.37 §5.6.7).
   - **Mandatory persistence ordering invariant:** All verified TUF metadata (`root`, `timestamp`, `snapshot`, `targets`) MUST be atomically persisted to local disk by the completion of Step 5—**strictly before** downloading, verifying, installing, replacing, or launching any binary artifact in Step 7. Android self-updates terminate the running process upon package installation, Desktop and Sync Server self-updates swap and relaunch binaries, and interrupted or failed artifact downloads MUST NEVER discard verified operational-key revocations (`root(N+1)`) or anti-rollback metadata version floors.
6. **Verify target platform, channel, updater compatibility, and anti-downgrade rules:**
   - Locate the exact target path in `targets.targets`.
   - Verify `custom.channel`, `custom.repo`, `custom.platform`, and `custom.artifact_kind` match the running client.
   - If `custom.min_updater_version` is present and non-null, parse it strictly as SemVer (rejecting malformed values) and verify `installed_version >= custom.min_updater_version`; if `installed_version < custom.min_updater_version`, refuse automatic installation and return an explicit **`ManualUpdateRequired`** status (never silently ignore).
   - Verify monotonic version floor (`custom.monotonic_build` / `custom.android_version_code` strictly `>` installed build for updates).
7. **Stream and verify binary artifact before installation:**
   - Stream the artifact to a private temporary file, enforcing a hard streaming byte cap equal to `target.length` (abort immediately if bytes received exceed `target.length`).
   - After EOF, verify `bytes_received == target.length` AND constant-time `SHA-256(file) == target.hashes.sha256`.
   - Perform any platform-required outer verification (e.g., Android `PackageManager` archive package ID + signing-certificate lineage check).
   - **Only now** proceed to install, replace, or launch the verified artifact.

---

## 5. Scheduled Freshness Refresh & Expiry Operations

Because `timestamp.json` (7-day expiry) and `snapshot.json` (14-day expiry) expire faster than release cadence:
- A dedicated scheduled GitHub Actions workflow in the `release` environment (for `stable`) refreshes and re-signs `timestamp.json` (and `snapshot.json` when approaching expiry) on a recurring schedule (e.g., every 48 hours), incrementing their `version` numbers without modifying `targets.json` or touching Offline Root keys.
- If a scheduled refresh fails, CI alerts the maintainer immediately. Clients MUST fail closed on expired `timestamp.json` or `snapshot.json` (never silently bypassing expiry); once the maintainer re-runs the refresh workflow, clients immediately resume updating without any Root rotation or app update.

---

## 6. Compromise Recovery & Revocation Procedures

### 6.1 Scenario A — Operational CI Key Compromise (`targets`, `snapshot`, or `timestamp`)

Triggered if a `release` or `preview` GitHub Environment secret is suspected exposed or a CI runner is compromised. **Offline Root remains intact; no emergency app update is required.**

1. **Contain:** Immediately disable affected release/refresh workflows and delete/revoke all secrets in the affected GitHub Environment (`release` or `preview`).
2. **Generate replacements:** Generate fresh dual-family operational keypairs (`ML-DSA-87` + `SLH-DSA-SHAKE-256s`) for every affected role (`targets`, `snapshot`, and `timestamp`). Store the new private keys in the sanitized GitHub Environment and record the new public keys.
3. **Revoke & rotate via Offline Root:** On the maintainer's offline workstation, unlock the Offline Root keys from the encrypted KeePassWM vault and construct `root(N+1).json`:
   - Increment `version` to `N+1` and refresh `expires`.
   - Remove the compromised public keys from `keys` and replace the affected role `keyids` with the fresh `ML-DSA-87` and `SLH-DSA-SHAKE-256s` key IDs (`threshold: 2`).
   - Sign `root(N+1).json` with **both** Offline Root keys (`ML-DSA-87` + `SLH-DSA-SHAKE-256s`).
4. **Republish consistent metadata:** Publish `<N+1>.root.json`, then re-sign verified clean `targets.json` (incremented version), `snapshot.json` (incremented version), and `timestamp.json` (incremented version) using the new operational keys.
5. **Audit & disclose:** Audit all releases and transparency log entries produced during the exposure window, yank any unauthorized artifact, verify clean Git tags via RFC 9980 OpenPGP v6, and publish a transparent security advisory. Existing clients automatically walk `root(N) -> root(N+1)` and reject all signatures from the revoked operational keys.

### 6.2 Scenario B — Single Root Key Family Compromise or Mathematical Break

Triggered if **one** of the two Offline Root keys is exposed (e.g., `ML-DSA-87` private key leaked while `SLH-DSA-SHAKE-256s` remains secret) **or** if a cryptanalytic break compromises one entire PQ algorithm family while the other family remains secure.

Because the mandatory dual-family invariant requires **both** families to verify, **an attacker with only one family STILL cannot forge a valid `root(N+1).json` or release.**

#### Subcase B1 — Single Root Key Leak (Algorithm Family Still Sound)
1. Generate a brand-new offline replacement keypair in the exposed family (e.g., new `ML-DSA-87` Root key) and store it in the encrypted KeePassWM vault + offline backup.
2. Construct `root(N+1).json` keeping the intact family's key and replacing the leaked family's key (`threshold: 2`).
3. Sign `root(N+1).json` with **both** the `root(N)` keys (satisfying the old Root threshold) **and** the new replacement key (satisfying `root(N+1)`'s threshold).
4. Publish `<N+1>.root.json` and destroy all copies of the leaked key. Existing clients verify the transition seamlessly without an emergency app update.

#### Subcase B2 — Cryptanalytic Break of an Entire Algorithm Family
1. Keep the unbroken algorithm family active; **never** drop down to single-family verification permanently.
2. Ship a client update across Desktop, Android, Sync Server, and Core adding a newly standardized independent PQ family (e.g., FIPS 206 `FN-DSA` or successor NIST standard) to the verifier's allowed family table.
3. Once clients adopt the new verifier, perform an Offline Root rotation `root(N+1).json` replacing the broken family with the new family (`UnbrokenFamily + NewFamily`, `threshold: 2`), and subsequently move the broken family to **Unsupported** in `rules/crypto-policy.md`.

### 6.3 Scenario C — Full Root Rotation (Scheduled vs Emergency Compromise)

#### Subcase C1 — Scheduled Proactive Root Rotation (Before Expiry)
1. At least 90 days before `root(N).json` expires, generate a fresh offline dual-family Root pair (`ML-DSA-87` + `SLH-DSA-SHAKE-256s`) and store it in the encrypted KeePassWM vault + encrypted offline backup.
2. Construct `root(N+1).json` referencing the new Root public keys (`threshold: 2`) and fresh `expires`.
3. Sign `root(N+1).json` with **all four keys** (both `root(N)` keys + both `root(N+1)` keys) so every client verifies continuity under `root(N)` and adopts `root(N+1)`.
4. Publish `<N+1>.root.json`, confirm clients chain cleanly, and securely retire the old `root(N)` private keys.

#### Subcase C2 — Emergency Full Root Compromise (Both Offline Root Families Compromised)
If **both** Offline Root key families are compromised simultaneously, automated TUF root chaining from the compromised `root(N)` can no longer be trusted because an attacker could sign a competing `root(N+1)`.

1. **Halt & advise:** Immediately pause all release distribution channels and publish an out-of-band security advisory signed with any unaffected secondary verification identity (e.g., hardware-backed Git/OpenPGP identity and GitHub Security Advisory).
2. **Generate clean genesis trust anchor:** On clean, verified offline hardware, generate a brand-new genesis `1.root.json` with fresh `ML-DSA-87` and `SLH-DSA-SHAKE-256s` Offline Root keys and fresh operational keys for `stable` and `preview`.
3. **Ship emergency re-pinned releases:** Publish an emergency update for Desktop, Android, Sync Server, and Extension embedding the new genesis `1.root.json` and its compiled-in `SHA-256` digest (`embedded_genesis_sha256`). Per [Section 4.2 Step 1](#42-exact-verification-order-strictly-before-touching-any-binary), when a client running the emergency release detects that its locally cached `genesis_sha256` differs from (or is missing compared to) `embedded_genesis_sha256`, it atomically wipes all cached `root`, `timestamp`, `snapshot`, and `targets` metadata from the compromised chain and bootstraps cleanly from the new compiled-in genesis `1.root.json`.
4. **Verify out-of-band:** Provide users with RFC 9980 OpenPGP v6 detached signatures, transparency-log inclusion proofs, and platform store / manual hash verification instructions to bootstrap onto the new genesis Root.

---

## 7. RFC 9980 OpenPGP v6 & Historical Release Integrity

TUF secures automated in-app updates; KeePassWM pairs TUF with two independent, ecosystem-standard audit layers for human verification and historical non-repudiation:

### 7.1 RFC 9980 Post-Quantum OpenPGP v6 (via Sequoia PGP)
- **Key profile:** Maintainer release OpenPGP v6 primary/signing keys using **RFC 9980** post-quantum algorithms:
  - Preferred: `ML-DSA-87+Ed448` and/or `SLH-DSA-SHAKE-256s` (with `ML-DSA-65+Ed25519` also permitted per [`rules/crypto-policy.md`](crypto-policy.md#43-application--release-signing)).
- **Tooling:** Generated, managed, and verified using **Sequoia PGP (`sq`)** (proven Rust OpenPGP implementation; never hand-written OpenPGP parsing).
- **Coverage:**
  - **Signed Git release tags** (`git tag -s`) on all five repositories (`keepasswm-core`, `keepasswm-desktop`, `keepasswm-android`, `keepasswm-extension`, `keepasswm-server`).
  - **Detached ASCII-armored `.asc` signatures** over `SHA256SUMS`, release archives, and TUF `root.json` snapshots so any user or auditor can verify artifacts offline with standard OpenPGP v6 tooling without trusting GitHub or KeePassWM's updater binary.

### 7.2 Append-Only Transparency Logging & RFC 3161 Trusted Timestamps
- **Transparency logs:** Every official release records its signed release manifest / TUF `targets.json` digest and artifact digests in an append-only public transparency log using **Sigstore Rekor** and/or **GitHub Immutable Artifact Attestations** (`.intoto.jsonl` bundles attached to the GitHub Release).
- **RFC 3161 Trusted Timestamps:** Release pipelines additionally obtain an **RFC 3161** timestamp token (`.tsr`) over the release manifest / `targets.json` SHA-256 digest (and/or Rekor signed entry timestamp) from a trusted TSA.
- **Security value:**
  - Proves cryptographically that a release existed at a specific UTC time **prior** to any subsequent key compromise (defeating backdated historical forgery).
  - Makes equivocation (serving a tampered binary to a targeted user) publicly detectable by log monitors.

---

## 8. Zero-Breakage Transitional Rollout Plan

Migration from deprecated signing mechanisms (Desktop standalone Ed25519 manifests; Android / Server / Extension unsigned SHA-256 release checksums) MUST preserve uninterrupted updates for all existing installations while completing well ahead of the **31 December 2027** NIST disallowance deadline for `<384-bit` ECC.

### 8.1 Rollout Sequence Overview

| Phase | Repository | Deliverable | Compatibility & Cutover Guarantee |
| :--- | :--- | :--- | :--- |
| **Phase 1A** | **`keepasswm-core`** | Implement pure deterministic TUF + dual-family PQ verifier module (`release_verify`, `#![forbid(unsafe_code)]`, caller-supplied `now_utc`) with shared positive & negative test vectors in `cases/release-verify/` (including single-family rejection, same-family duplicate rejection, expiry, rollback, channel mismatch, and root-rotation chains), exposed via `kpwm_core_call`. | Zero breaking change to existing `merge.*` or `sync.*` C ABI operations. |
| **Phase 1B** | **Offline Root & CI Bootstrap** | Maintainer generates Offline Root (`ML-DSA-87` + `SLH-DSA-SHAKE-256s`) for `stable` and `preview` inside encrypted KeePassWM vault (+ offline backup); generates RFC 9980 OpenPGP v6 key via `sq`; configures branch-restricted `release` and `preview` GitHub Environments with operational keys and scheduled Timestamp/Snapshot refresh. | Purely additive publishing alongside existing release assets. |
| **Phase 1C** | **`keepasswm-desktop`** | **Step 1 (Dual-sign bridge):** CI publishes **both** legacy Ed25519 manifest AND TUF dual-family PQ bundle. Ship transitional Desktop release linking `keepasswm-core`'s TUF verifier (signed by both Ed25519 and TUF) so existing Desktop users upgrade seamlessly.<br>**Step 2 (Cutover):** Desktop updater switches to mandatory TUF dual-family PQ verification (fail-closed if TUF invalid/missing); CI keeps dual-signing for 1–2 transitional releases to bridge lagging users.<br>**Step 3 (Retire Ed25519):** Stop publishing Ed25519 manifests and remove Ed25519 verifier code well before 31 Dec 2027. | Zero broken upgrades for existing users; clean removal of deprecated Ed25519 signing. |
| **Phase 1D** | **`keepasswm-android`** | **Step 1 (Updater + Lineage):** Integrate `keepasswm-core` TUF dual-family PQ verifier into `ModernAppUpdater` (verifying TUF bundle + exact SHA-256/size before APK handoff) and update `ModernAppUpdater`'s exact-signing-certificate check to support Android signing-key **rotation lineage** (`SigningInfo.getSigningCertificateHistory()` / proof-of-rotation).<br>**Step 2 (CI dual-channel TUF):** Update `modern-ui-sign.yml` to publish TUF dual-family PQ metadata for both `stable` (`release` env) and `preview` (`preview` env), plus RFC 9980 signatures & attestations.<br>**Step 3 (Future Android 17 `v3.2`):** When Android 17 APK Signature Scheme `v3.2` (hybrid `ML-DSA-65/87`) is broadly deployed, rotate the APK outer signing key with proof-of-rotation lineage while TUF PQ verification continues protecting all Android versions. | Existing Android installs update cleanly via `PackageManager`; new installs enforce TUF PQ verification before installing APKs; future v3.2 APK key rotation works without uninstall/reinstall. |
| **Phase 1E** | **`keepasswm-server` (`keepasswm-syncd`)** | Embed `keepasswm-core`'s Rust `release_verify` crate directly inside `keepasswm-server-update` (zero FFI needed), verifying `stable` TUF dual-family PQ metadata + artifact SHA-256/size before atomically swapping the `keepasswm-syncd` binary. | Replaces HTTPS + unsigned SHA-256 checksum self-updates with full offline-rooted PQ verification. |
| **Phase 1F** | **`keepasswm-extension`** | Publish external `stable` and `preview` TUF dual-family PQ manifests covering `.crx`, `.xpi`, `updates.xml`, and source archives, alongside RFC 9980 OpenPGP v6 `.asc` signatures and transparency attestations. Retain existing Chromium CRX3 outer key (preserving extension ID and Desktop native-messaging allowlist) and Mozilla AMO `.xpi` signing under [`rules/crypto-policy.md` Section 4.4](crypto-policy.md#44-platform-imposed-classical-wrappers-explicit-policy-exceptions). | Zero breakage for browser extension IDs, auto-updates, or Desktop native messaging; full independent PQ verification for all extension artifacts. |

### 8.2 Verification Test Matrix Required for Phase 1A (`keepasswm-core`)

Before any client enables TUF verification in production, `keepasswm-core`'s `cases/release-verify/` shared vector suite MUST prove fail-closed rejection of all of the following negative scenarios:

1. Valid `ML-DSA-87` signature alone (missing `SLH-DSA-SHAKE-256s`) -> **REJECT**.
2. Valid `SLH-DSA-SHAKE-256s` signature alone (missing `ML-DSA-87`) -> **REJECT**.
3. Two valid `ML-DSA-87` signatures from two distinct keys (same family) -> **REJECT**.
4. Two valid `SLH-DSA-SHAKE-256s` signatures from two distinct keys (same family) -> **REJECT**.
5. Duplicate `keyid` entries anywhere in the `signatures` array (even when all required distinct signatures are also present) -> **REJECT** (hard-rejected per Section 2.1).
6. Expired `timestamp.json`, expired `snapshot.json`, expired `targets.json`, or expired final `root(N).json` (including when `N == K` with zero rotations) -> **REJECT**.
7. Metadata version rollback (`version < cached_version`) on `root`, `timestamp`, `snapshot`, or `targets` -> **REJECT**.
8. Target `monotonic_build` / `android_version_code` downgrade (`<=` installed version on update) -> **REJECT**; `custom.min_updater_version` greater than `installed_version` -> refuse auto-install with `ManualUpdateRequired` (and malformed `min_updater_version` -> **REJECT**).
9. Cross-channel replay (`preview` metadata or `preview` target fed to a `stable` verifier) -> **REJECT**.
10. Artifact size mismatch or `SHA-256` digest mismatch -> **REJECT**.
11. Root chain gap (`1.root.json` -> `3.root.json` skipping `2.root.json`), invalid `root(N-1)` signature on `root(N)`, invalid `root(N)` self-signature, or `keyid != sha256(canonical_json(key_obj))` -> **REJECT**.
12. Malformed JSON, duplicate JSON keys, floating-point numbers, oversized metadata, unexpected v1 `delegations` block, or non-canonical signed payload mutation -> **REJECT**.

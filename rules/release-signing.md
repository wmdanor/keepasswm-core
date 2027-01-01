# KeePassWM Agile Multi-Signature Release Signing Specification

- **Document:** Agile Multi-Signature Release Signing Specification (`release-signing`)
- **Specification version:** `1` (`SIGNING_SPEC_VERSION = 1`)
- **Standards basis:**
  - **TUF v1.0.37** (The Update Framework) + **TAP 9** (Mandatory metadata signing schemes) + **TAP 21 v1** (ML-DSA signing scheme for TUF metadata)
  - **NIST FIPS 204** (`ML-DSA-87`, lattice-based signatures; **RFC 9881** SPKI encoding) & **NIST FIPS 205** (`SLH-DSA-SHAKE-256s`, stateless hash-based signatures; **RFC 9909** SPKI encoding)
  - **RFC 9980** (OpenPGP v6 Post-Quantum Cryptography, via Sequoia PGP)
  - **Sigstore Rekor** / GitHub Immutable Artifact Attestations & **RFC 3161** Trusted Timestamps
- **Applies to:** Release signing and update verification across all KeePassWM repositories (`keepasswm-core`, `keepasswm-desktop`, `keepasswm-android`, `keepasswm-extension`, and `keepasswm-server` / `keepasswm-syncd`).
- **Companion policy:** [`rules/crypto-policy.md`](crypto-policy.md) (KeePassWM Ecosystem Cryptographic Policy v1).

---

## 1. Design Goals & Non-Custom Standards Principle

KeePassWM release signing is built strictly on **established, peer-reviewed standards** (TUF v1.0.37, TAP 9, TAP 21 v1, FIPS 204, FIPS 205, RFC 9881, RFC 9909, RFC 9980, Rekor/GitHub Attestations, and RFC 3161). **It is NOT a custom cryptographic protocol.**

Because **TAP 21 v1** standardizes `ML-DSA` only and no upstream TUF TAP yet standardizes `SLH-DSA`, KeePassWM implements **TAP 21 v1 verbatim for `ML-DSA-87`** (`keytype: "ml-dsa"`, `scheme: "ml-dsa-87/1"`) and defines a narrowly scoped, versioned **KeePassWM TUF custom scheme extension** under TAP 9 for `SLH-DSA-SHAKE-256s` (`keytype: "kpwm-slh-dsa"`, `scheme: "kpwm-slh-dsa-shake-256s/1"`) that reuses TAP 21's exact pre-signing framing and RFC 9909 SPKI encoding (see [Section 3.1](#31-scheme-identifiers--verifier-dispatch-tap-21--tap-9-extension)). If an upstream TUF TAP later standardizes SLH-DSA, KeePassWM can adopt it cleanly via Offline Root rotation with zero wire-format redesign.

### 1.1 Threat Model & Security Guarantees
The architecture MUST defend against all of the following threats simultaneously:

| Threat | Mitigation in This Specification |
| :--- | :--- |
| **Arbitrary artifact forgery** (compromised CDN, mirror, or GitHub release asset tampering) | End-to-end cryptographic signature verification from pinned Offline Root down to exact artifact `SHA-256` and byte length before installation. |
| **Single PQ family cryptanalytic break** (e.g., future break in lattice-based cryptography) | **Mandatory dual-family multi-signature** requiring valid signatures from **both** a lattice-based key (`ML-DSA-87`) **and** a hash-based key (`SLH-DSA-SHAKE-256s`) on every signed role. |
| **Operational CI key compromise** | Strict online/offline trust separation plus **role-separated CI signing jobs and distinct TUF role keys**: `targets` signing keys live in channel-isolated GitHub Environments (**`release`** with mandatory maintainer required reviewers for `stable`, branch-restricted **`preview`** for `preview`), signed in a dedicated job separate from `snapshot`/`timestamp` signing jobs, with **zero unattended scheduled cron workflows** ever touching signing keys. Offline Root keys never touch CI and can revoke/replace compromised operational keys without requiring an emergency app update. |
| **Channel confusion / preview-to-stable escalation** | Completely isolated `stable` and `preview` TUF channel repositories with disjoint genesis roots, disjoint operational keys (`targets`, `snapshot`, `timestamp` per channel), separate GitHub Environments (**`release`** vs **`preview`**), separate per-channel local client state directories, and explicit path/channel metadata checks. |
| **Freeze attacks** (withholding newer security releases indefinitely) | Bounded `timestamp.json` (1-year) and `snapshot.json` (1-year) expiry timestamps verified fail-closed against caller-supplied UTC time, refreshed on every release (and optionally on demand via manual `workflow_dispatch`). See [Section 1.2](#12-solo-maintainer-tuf-deviations--rationale) for the solo-maintainer freeze-attack rationale and clean path to shorter expiries if KeePassWM ever expands to external users. |
| **Rollback & downgrade attacks** (serving an older legitimately signed vulnerable release) | Monotonic TUF metadata `version` numbers persisted locally (with TUF v1.0.37 fast-forward recovery on key rotation), plus per-platform monotonic version / `versionCode` floor checks against the currently installed build. |
| **Mix-and-match attacks** (combining valid metadata from different release states) | `snapshot.json` binds exact versions and SHA-256 digests of all `targets` metadata (`consistent_snapshot: true`). |
| **Post-compromise backdating & equivocation** | Append-only transparency logging (Sigstore Rekor / GitHub immutable attestations) and/or RFC 3161 trusted timestamps, plus detached RFC 9980 OpenPGP v6 release and Git tag signatures for independent human verification. |

### 1.2 Solo-Maintainer TUF Deviations & Rationale

KeePassWM implements **standard TUF v1.0.37** metadata, verification rules, and role separation, while making **three intentional, documented operational departures** from default TUF enterprise/multi-maintainer assumptions because KeePassWM is a solo-maintained project built for long-term, low-touch maintenance:

1. **20-year Offline Root expiry (no forced periodic Root rotation):**
   - *Default TUF assumption:* Short-to-medium (typically 1-year) Root expiry with recurring manual Root rotation ceremonies.
   - *Why KeePassWM deviates:* For a solo-maintained project entering low-touch maintenance mode, forced periodic manual Root rotation creates a severe self-inflicted update-bricking risk (a single missed calendar rotation bricks every existing installation's updater) that outweighs its security benefit when Offline Root keys never touch CI or online signing servers.
   - *KeePassWM policy:* Offline Root expiry is set to a **20-year horizon** (for example, `2047`), with **no scheduled Root rotation**. Root rotates strictly **on demand**—upon key compromise, operational key revocation, or cryptographic algorithm upgrade/retirement.
2. **Offline Root custody in the maintainer's encrypted main KeePassWM vault + existing offline vault backups (NO separate vault, NO air-gapped device):**
   - *Default TUF assumption:* Dedicated Hardware Security Modules (HSMs) or dedicated air-gapped offline signing machines.
   - *Why KeePassWM deviates:* In KeePassWM's solo-maintainer threat model, the high-value security boundary is **strict isolation from GitHub Actions, GitHub Environments, CI runners, and git repositories**. Requiring a separate dedicated vault or dedicated air-gapped device is operationally unrealistic for a solo maintainer who already maintains encrypted offline backups of their main KeePassWM vault; moreover, if an adversary ever decrypted the maintainer's main password vault, app release forgery would be strictly dominated by total credential compromise.
   - *KeePassWM policy:* Store both Offline Root private keys (`ML-DSA-87` + `SLH-DSA-SHAKE-256s`) in the maintainer's encrypted main KeePassWM vault backed by the maintainer's existing offline vault backups. Offline Root private keys remain **strictly forbidden** from ever touching GitHub Actions, GitHub Environments, CI secrets, build runners, or git repositories. *(Explicit residual risk: compromise of an unlocked device holding the main vault could expose both Root key families simultaneously, triggering emergency full-root replacement under [Section 6.3 Subcase C2](#subcase-c2--emergency-full-root-compromise-both-offline-root-families-compromised).)*
3. **1–2 year `targets`, `snapshot`, and `timestamp` expiry with NO unattended background refresh cron:**
   - *Default TUF assumption:* Short-lived (1–7 day) `timestamp.json` and `snapshot.json` metadata continuously re-signed by an online server or scheduled cron job to defend external users against freeze attacks.
   - *Why KeePassWM deviates:*
     1. GitHub Actions automatically disables scheduled `cron` workflows after **60 days of repository inactivity**, which would silently let short-lived metadata expire and brick updaters during quiet maintenance periods.
     2. Because the maintainer is both the sole publisher and sole user of KeePassWM, no network attacker can conceal a release the maintainer just published (and the maintainer can always verify or build locally).
   - *KeePassWM policy:* Set **`targets.json` expiry to 2 years (730 days)** and **`snapshot.json` & `timestamp.json` expiry to 1 year (365 days)**, refreshed automatically whenever a release (or preview) is cut—with **zero unattended scheduled cron workflows** ever touching signing keys. An optional manual **`workflow_dispatch`** freshness refresh workflow may be run by the maintainer during periodic security audits if desired.
   - *Standard TUF guarantees preserved:* KeePassWM **keeps separate `timestamp` and `snapshot` roles** with **distinct TUF role keys from `targets`** inside the standard TUF v1.0.37 metadata chain. Rollback protection, mix-and-match defense, fast-forward recovery, and single-role revocation remain 100% standard and compliant—and if KeePassWM ever expands to external users, shorter expiries and automated refresh can be turned on cleanly with zero metadata format or client verifier changes.

---

## 2. Role & Trust-Separation Architecture

KeePassWM separates **long-term trust** (Offline Root in the maintainer's encrypted main KeePassWM vault) from **release operations** (environment-restricted CI) and separates **release artifact signing (`targets`)** from **metadata freshness signing (`timestamp` + `snapshot`)** via distinct TUF role keys and separate CI signing jobs—with **zero unattended scheduled cron workflows**—using standard TUF v1.0.37 roles replicated across two fully isolated channel repositories (`stable` and `preview`).

### 2.1 Mandatory Dual-Family Multi-Signature Invariant

Every KeePassWM TUF role (`root`, `targets`, `snapshot`, `timestamp`, and any future delegated targets role) MUST satisfy **mandatory dual-family post-quantum multi-signature**:

1. **Two independent mathematical families required:** Every signed metadata file MUST carry valid signatures from **BOTH**:
   - **Family A (Lattice — FIPS 204 / TAP 21 v1):** `ML-DSA-87` (`keytype: "ml-dsa"`, `scheme: "ml-dsa-87/1"`), **AND**
   - **Family B (Stateless Hash-Based — FIPS 205 / KeePassWM TAP 9 extension):** `SLH-DSA-SHAKE-256s` (`keytype: "kpwm-slh-dsa"`, `scheme: "kpwm-slh-dsa-shake-256s/1"`).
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

### 2.2 Role Definitions, Key Custody & Environment Separation

| TUF Role | Storage & Trust Boundary | Key Families & Threshold | Expiry Horizon | Responsibilities |
| :--- | :--- | :--- | :--- | :--- |
| **Offline Root (`root.json`)** | Stored in the maintainer's **encrypted main KeePassWM vault + existing offline vault backups** (no separate vault and no air-gapped device required; see [Section 1.2](#12-solo-maintainer-tuf-deviations--rationale)). **NEVER** stored in GitHub Actions, GitHub Environments, CI secrets, build runners, or git repositories. | `1 x ML-DSA-87` + `1 x SLH-DSA-SHAKE-256s` (`threshold: 2`, dual-family required) | **20 years** (e.g., `2047`; **no scheduled Root rotation** — rotates strictly on demand) | Root of trust. Signs `root(N).json` and delegates public keys and thresholds for `targets`, `snapshot`, and `timestamp`. Performs operational key revocation/rotation or algorithm upgrades without shipping an emergency app update. |
| **Operational Targets (`targets.json`)** | Stored strictly in channel-isolated GitHub Environments (**NEVER** as repository-level GitHub Actions secrets): **`release`** for `stable` (protected `modern-ui` / `main` & release tags only, **with mandatory maintainer required reviewers**), **`preview`** for `preview` (branch-restricted trusted signing workflow only; never executes untrusted PR code). Signed in its own dedicated CI job with explicit job-level secret injection; never reachable by any unattended cron or freshness-only refresh workflow. | `1 x ML-DSA-87` + `1 x SLH-DSA-SHAKE-256s` (`threshold: 2`, dual-family required) | **2 years (730 days)** *(refreshed automatically on every release/preview cut)* | Top-level targets role in v1 (no TAP 3 delegations). Signs exact release artifact paths, byte lengths, `SHA-256` hashes, and custom platform/channel/monotonic-version metadata. Rotatable cleanly by Offline Root. |
| **Snapshot (`snapshot.json`)** | Distinct TUF role keys separate from `targets`, stored strictly in branch-protected GitHub Environments (**NEVER** as repository-level GitHub Actions secrets) and signed in a **separate CI job** during release/preview publishing (`release` environment with mandatory maintainer required reviewers for `stable`, branch-restricted `preview` environment for `preview`). Within a shared channel environment (`release` or `preview`), explicit job-level secret injection—**forbidding `secrets: inherit`, `toJSON(secrets)`, and any `targets`-secret reference**—isolates the freshness runner from `targets` keys at runtime (backed by protected-branch workflow review and mandatory maintainer approval for `stable`). Never touched by unattended cron; if environment-ACL isolation from `targets` keys is desired for an optional manual `workflow_dispatch` refresh workflow, it MUST use a dedicated branch-protected, maintainer-approved manual-refresh environment instead of repository-level secrets. | `1 x ML-DSA-87` + `1 x SLH-DSA-SHAKE-256s` (`threshold: 2`, dual-family required) | **1 year (365 days)** *(refreshed automatically on every release/preview cut; optional manual `workflow_dispatch` refresh)* | Lists exact `version` (and `hashes.sha256` + `length`) of `targets.json` (and any future delegated targets metadata), preventing mix-and-match attacks. |
| **Timestamp (`timestamp.json`)** | Same distinct freshness-role boundary, strict GitHub Environment storage (**NEVER** repository-level GitHub Actions secrets), and separate CI job as `snapshot` (distinct TUF role keys from `targets`; explicit job-level secret injection forbidding `secrets: inherit`, `toJSON(secrets)`, and any `targets`-secret reference; zero unattended crons; optional dedicated branch-protected, maintainer-approved manual-refresh environment if environment-ACL isolation from `targets` keys is desired for manual `workflow_dispatch` refresh). | `1 x ML-DSA-87` + `1 x SLH-DSA-SHAKE-256s` (`threshold: 2`, dual-family required) | **1 year (365 days)** *(refreshed automatically on every release/preview cut; optional manual `workflow_dispatch` refresh)* | Freshness indicator pointing to the current `snapshot.json` version, length, and `SHA-256` digest, preserving standard TUF rollback and freeze verification mechanics. |

**Offline Root Key Custody Summary:**
- Both Offline Root private keys (`ML-DSA-87` + `SLH-DSA-SHAKE-256s`) live in the maintainer's **encrypted main KeePassWM vault**, protected by the maintainer's existing encrypted offline vault backups (no separate vault and no dedicated air-gapped device required; see [Section 1.2](#12-solo-maintainer-tuf-deviations--rationale)).
- **Hard CI isolation boundary:** Offline Root private keys are **strictly forbidden** from ever entering GitHub Actions, GitHub Environments, CI secrets, build runners, or git repositories.
- **Explicit residual risk:** If an attacker compromised an unlocked online device holding the main vault, both Root key families could be exposed simultaneously, requiring emergency full-root replacement under [Section 6.3 Subcase C2](#subcase-c2--emergency-full-root-compromise-both-offline-root-families-compromised).

### 2.3 Channel Isolation (`stable` vs `preview`) & Role Isolation

To ensure a compromise of the `preview` environment or a freshness-signing step can **never** tamper with, forge, freeze, or roll back `stable` releases:

1. **`stable` and `preview` are distinct TUF repository trees** (`tuf/stable/` and `tuf/preview/`), each anchored by its own pinned genesis `1.root.json` and delegating **disjoint** `targets`, `snapshot`, and `timestamp` keypairs across two channel-isolated GitHub Environments:
   - `stable`: **`release`** environment (protected `modern-ui` / `main` & release tags only, **with mandatory maintainer required reviewers**).
   - `preview`: **`preview`** environment (branch-restricted trusted signing workflow only).
2. **Strict environment-scoped secrets, job-level role separation & zero unattended crons:**
   - **No repository-level signing secrets:** Storing **any** TUF signing key (`targets`, `snapshot`, or `timestamp`) as a repository-level GitHub Actions secret is **strictly forbidden**, because repository-level secrets have no deployment-branch protection and no required-reviewer gates. Every operational TUF signing key MUST live inside a branch-protected GitHub Environment (`release` with mandatory maintainer required reviewers for `stable`, branch-restricted `preview` for `preview`, or—when environment-ACL isolation is desired for optional manual refresh—a dedicated branch-protected, maintainer-approved manual-refresh environment).
   - **Zero unattended scheduled cron workflows:** No unattended scheduled cron workflow may ever run or hold access to any signing keys (`targets`, `snapshot`, or `timestamp`).
   - **Separate CI jobs & explicit job-level secret injection:** Within every release or preview publishing workflow, `targets.json` signing and `snapshot.json` + `timestamp.json` signing execute in **separate CI jobs** using **distinct TUF role keys**: the `targets` job explicitly injects only `targets` keys, and the downstream freshness job explicitly injects only `snapshot` and `timestamp` keys. Using **`secrets: inherit`**, **`toJSON(secrets)`**, or any `targets`-secret reference inside a freshness-signing job (or any optional manual `workflow_dispatch` refresh workflow) is **strictly forbidden**. Within a shared channel environment (`release` or `preview`), this explicit job-level secret injection isolates the freshness runner from `targets` keys at runtime (backed by protected-branch workflow review and mandatory maintainer approval for `stable`).
   - **Optional manual `workflow_dispatch` freshness refresh:** If an optional **manual `workflow_dispatch`** freshness refresh workflow is ever configured (for example, to extend `snapshot.json` / `timestamp.json` expiry during a quiet maintenance year), it MUST be manually triggered by the maintainer (never scheduled), MUST require mandatory maintainer reviewer approval for `stable`, and MUST forbid `secrets: inherit`, `toJSON(secrets)`, and any `targets`-secret reference. If environment-ACL isolation from `targets` keys (beyond runtime job-level secret injection within the shared channel environment) is desired for an optional manual `workflow_dispatch` freshness-refresh workflow, a dedicated branch-protected, maintainer-approved manual-refresh environment MUST be used instead of repository-level secrets.
3. **Explicit path and channel binding:** Every target path is channel-namespaced (`stable/<repo>/<version>/<artifact>` vs `preview/<repo>/<pr-or-ref>/<artifact>`) and carries `custom.channel` (`"stable"` or `"preview"`).
4. **Strict client pinning & separate local caches:**
   - Standard production builds pin **only** the `stable` genesis `1.root.json` and reject any target whose path prefix or `custom.channel` is not `"stable"`.
   - Opt-in preview builds (or explicit preview check flows) select the `preview` trust anchor, enforce `custom.channel == "preview"`, and MUST store cached TUF state in a separate channel directory (Section 4.2 Step 1).
5. **No PR code execution with signing secrets:** Consistent with KeePassWM's existing signing workflow boundary (such as Android `modern-ui-sign.yml`), workflows with access to `release` or `preview` environment signing keys MUST NEVER check out or execute untrusted pull-request code.

---

## 3. Cryptographic Agility & Metadata Schema

### 3.1 Scheme Identifiers & Verifier Dispatch (TAP 21 & TAP 9 Extension)

Every TUF key object declares explicit `keytype` and `scheme` fields (TAP 9) so verifiers dispatch strictly through an allowlisted scheme table:

| `keytype` | `scheme` | Standard | Algorithm Family | Public Key Encoding (`keyval.public`) | Status (Policy v1) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `"ml-dsa"` | `"ml-dsa-87/1"` | **TUF TAP 21 v1** + NIST FIPS 204 (pure `ML-DSA-87`, empty context `""`) | `Lattice` | PEM encoding of DER `SubjectPublicKeyInfo` per **RFC 9881** (`id-ml-dsa-87`, OID `2.16.840.1.101.3.4.3.19`, absent parameters) | **Required (Family A)** |
| `"kpwm-slh-dsa"` | `"kpwm-slh-dsa-shake-256s/1"` | **KeePassWM TUF custom scheme extension** (per TAP 9, mirroring TAP 21 v1 framing) + NIST FIPS 205 (pure `SLH-DSA-SHAKE-256s`, empty context `""`) | `HashBased` | PEM encoding of DER `SubjectPublicKeyInfo` per **RFC 9909** (`id-slh-dsa-shake-256s`, OID `2.16.840.1.101.3.4.3.30`, absent parameters) | **Required (Family B)** |

- **Pre-signing byte string (TAP 21 v1 — raw TUF metadata is NEVER signed directly):**
  - For **both** `"ml-dsa-87/1"` (normative TAP 21 v1) and `"kpwm-slh-dsa-shake-256s/1"` (KeePassWM TAP 9 extension mirroring TAP 21 v1), the raw canonical JSON bytes `MSG` of `"signed"` are **NEVER** signed directly.
  - Signers and verifiers MUST construct the exact 68-byte domain-separated pre-signing byte string:
    ```text
    0x74 || 0x75 || 0x66 || 0x01 || SHA-512(MSG)
    ```
    where `0x74 || 0x75 || 0x66` is ASCII `"tuf"`, `0x01` is the single-byte protocol version `1` bound to the `/1` suffix of the trusted key's `scheme`, `SHA-512` is FIPS 180-4 SHA-512 (64 bytes), and `MSG` is the TUF / OLPC canonical JSON encoding of `"signed"`.
  - Signatures MUST be generated and verified with **pure** `ML-DSA.Sign`/`ML-DSA.Verify` (FIPS 204) or **pure** `SLH-DSA.Sign`/`SLH-DSA.Verify` (FIPS 205) using an **empty context** (`""`), NEVER `HashML-DSA` or `HashSLH-DSA`.
  - Verifiers MUST reconstruct the 68-byte pre-signing byte string themselves from `"signed"`, parse the protocol version strictly from the trusted key's `scheme` (rejecting any version other than `1`, with no leading zeros and no fallback), verify that the parsed DER `SubjectPublicKeyInfo` OID matches the declared `scheme` parameter set (`2.16.840.1.101.3.4.3.19` for `"ml-dsa-87/1"`, `2.16.840.1.101.3.4.3.30` for `"kpwm-slh-dsa-shake-256s/1"`) with absent `AlgorithmIdentifier` parameters, and MUST NEVER infer parameter sets or versions from signature length or bytes.
- **Why `SLH-DSA-SHAKE-256s` is namespaced as a KeePassWM extension:** TAP 21 v1 defines ML-DSA only and does not specify SLH-DSA. Using the explicitly namespaced `keytype: "kpwm-slh-dsa"` and `scheme: "kpwm-slh-dsa-shake-256s/1"` avoids any identifier collision if a future upstream TUF TAP standardizes SLH-DSA with different framing, while reusing TAP 21's exact domain-separated pre-signing construction and RFC 9909 SPKI encoding.
- **Key ID (`keyid`):** Lowercase 64-character hex `SHA-256` digest of the TUF canonical JSON representation of the key object `{"keytype":..., "keyval":{"public":...}, "scheme":...}` (TUF v1.0.37 §4.2), computed over the exact `keyval.public` PEM string stored in the JSON (never re-wrapped or whitespace-normalized before hashing). Verifiers MUST recompute `sha256(canonical_json(key_obj))` for every key in Root (and any future delegated metadata) and hard-reject any key whose map key does not match its computed digest.
- **Signature encoding (`sig`):** Lowercase ASCII hex of the raw FIPS 204 §7.2 (4,627 bytes) or FIPS 205 (29,792 bytes) signature bytes computed over the 68-byte pre-signing byte string above.
- **Fail-closed agility:** Unknown `keytype` or `scheme` values MUST be ignored when counting valid signatures (never causing a crash, never counting toward threshold or family coverage) so future schemes can be introduced in `root.json` during staggered rollouts without breaking older verifiers once threshold/family rules are met—while unapproved/deprecated schemes in the disallow list and malformed/mismatched known schemes (e.g., unsupported `/2` version or wrong SPKI OID) are hard-rejected.
- **Zero wire-format redesign on algorithm evolution:** Adding a future PQ family (for example, FIPS 206 `FN-DSA`, a future upstream SLH-DSA TAP, or a successor NIST standard) or retiring an older scheme requires only:
  1. Shipping a normal client update that adds the new `scheme` string and its `algorithm_family` to the verifier's dispatch table, and
  2. Issuing an Offline Root rotation `root(N+1).json` introducing the new key (and later retiring the old key).

### 3.2 Proactive Cryptographic Agility & Upgrade Triggers

`ml-dsa-87/1` + `kpwm-slh-dsa-shake-256s/1` is the **v1 baseline as of January 2027, NOT a permanently frozen algorithm pair**. KeePassWM MUST proactively evaluate newly standardized and newly audited cryptographic algorithms and backends rather than waiting for a break or deprecation deadline:

- **Official upstream TUF SLH-DSA TAP:** When an official upstream TUF TAP standardizes SLH-DSA, proactively evaluate migrating from KeePassWM's namespaced `kpwm-slh-dsa-shake-256s/1` extension to the upstream TAP scheme via Offline Root rotation.
- **Newly standardized NIST / IETF PQ signature families:** Proactively evaluate newly finalized post-quantum signature standards (such as NIST FIPS 206 `FN-DSA` / Falcon or future standardized PQ signature families) for inclusion in the verifier's dispatch table and future dual-family sets.
- **Independently audited Rust / C++ PQC backends:** Proactively evaluate migrating `keepasswm-core` and release signing tooling onto independently audited, GPL-3.0-compatible FIPS 204/205 implementations as they mature (tracked alongside the time-bounded RustCrypto exception in [`rules/crypto-policy.md` Section 1](crypto-policy.md#1-scope--core-security-principles)).
- **Periodic security audits (every few months):** At every periodic security review (every few months, and immediately upon any cryptanalytic advance or library security advisory), actively review whether newer, stronger, or better-audited signing schemes should be added or rotated in, following [`rules/crypto-policy.md` Section 6](crypto-policy.md#6-algorithm-lifecycle-continuous-review--proactive-upgrade-policy).

### 3.3 Canonical Target Custom Metadata (`targets.json`)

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
    "monotonic_build": 42,
    "min_updater_version": "2.8.0-wm.10",
    "android_package_id": null,
    "android_version_code": null
  }
}
```

Platform-specific monotonic build and updater-compatibility enforcement:
- **Global monotonicity of `custom.monotonic_build`:** `custom.monotonic_build` MUST be a positive integer (`>= 1`) that increases **strictly monotonically across the entire lifetime** of a `(repo, platform, artifact_kind)` product line and MUST **never** reset on minor or major SemVer bumps (for example, if `2.8.0-wm.12` has `monotonic_build: 42`, then a subsequent `2.9.0-wm.1` MUST have a strictly higher counter such as `43`, never `1`).
- **Strict agreement between `custom.monotonic_build` and `custom.version`:** Verifiers MUST parse `custom.version` strictly as SemVer (hard-rejecting malformed strings) and enforce consistency with `custom.monotonic_build` against the installed build `(installed_monotonic_build, installed_version)`:
  - **Updates:** **BOTH** `custom.monotonic_build > installed_monotonic_build` **AND** `semver(custom.version) > semver(installed_version)` MUST hold.
  - **Explicit offline re-verification of an installed release:** Either **both** are equal (`==` on both) or **both** are strictly greater (`>` on both).
  - **Disagreement / inversion -> fail closed:** If `custom.monotonic_build` and `custom.version` disagree in ordering (for example, `monotonic_build` increases while `version` decreases or stays equal, or `version` increases while `monotonic_build` decreases or stays equal), the verifier MUST **fail closed and reject** the target.
- **Android:** `custom.android_package_id` MUST match the installed package ID (`io.github.wmdanor.keepasswm` or `io.github.wmdanor.keepasswm_nonet`), and `custom.android_version_code` MUST be strictly greater than (`>`) the installed `PackageInfo.LongVersionCode` (preventing cross-variant substitution and rollback), in addition to the `monotonic_build` / `version` consistency check above.
- **Desktop / Sync Server / Extension:** `custom.repo`, `custom.platform`, and `custom.artifact_kind` MUST match the host target (or expected manual verification target for Extension), enforcing the strict `monotonic_build` + `version` rules above.
- **Minimum updater version (`custom.min_updater_version`):** Optional SemVer string (or `null` when unconstrained). If present and non-null, the verifier MUST parse it strictly as SemVer (hard-rejecting malformed values) and compare the currently running app/updater version against `custom.min_updater_version`. If `installed_version < custom.min_updater_version`, the verifier MUST refuse automatic installation and return an explicit **`ManualUpdateRequired`** status (with the required minimum version so the UI can direct the user to a manual update) rather than silently ignoring the field.

---

## 4. Canonical Serialization & Deterministic Verification Order

### 4.1 Canonical Serialization (TUF / OLPC Canonical JSON)

All TUF metadata (`root`, `timestamp`, `snapshot`, `targets`) MUST follow TUF v1.0.37 / OLPC Canonical JSON:
- UTF-8 encoding with no BOM.
- JSON object keys sorted lexicographically by Unicode code point (all TUF keys are ASCII).
- No insignificant whitespace (`:` and `,` have no surrounding spaces; no trailing newline inside the signed byte sequence).
- **Exact OLPC Canonical JSON string-escaping rule (critical for multi-line PEM public keys):** When serializing parsed metadata objects (`signed` or a key object for `keyid` computation) into OLPC Canonical JSON bytes, escape **only** quotation mark `"` (`\"`) and reverse solidus `\` (`\\`). All other UTF-8 characters—including literal LF (`0x0A`) newline bytes inside multi-line PEM `keyval.public` strings—MUST be emitted **verbatim** as raw UTF-8 bytes (**NEVER** escaped as `\n`, `\u000a`, or `\/`).
  - **Implementer requirement (`serde_json::Serializer::with_formatter`):** Standard RFC 8259 JSON serializers (such as default `serde_json` or default `json.dumps`) escape `0x0A` as `\n` (and may escape control characters as `\uXXXX`), which produces **different `keyid` digests and different signed `MSG` bytes** than TUF / OLPC Canonical JSON (`securesystemslib` / `python-tuf`). On-the-wire metadata files remain standard RFC 8259 UTF-8 JSON (decoding to strings containing `0x0A` newlines). To stay 100% compliant with [`AGENTS.md`](../AGENTS.md#use-built-in-and-proven-code-first) (never hand-writing a JSON serializer), Phase 1A (`keepasswm-core`) MUST implement OLPC Canonical JSON for both `keyid` hashing and `MSG` reconstruction via **`serde_json::Serializer::with_formatter`** using a custom `serde_json::ser::Formatter` that overrides `write_char_escape` (escaping **only** `"` and `\` and preserving literal `0x0A` LF bytes inside PEM strings, verified byte-for-byte compatible with `securesystemslib` / `python-tuf`).
- **Strict parser requirements (`keepasswm-core`):**
  - Reject duplicate JSON object keys.
  - Reject floating-point numbers anywhere in signed metadata.
  - Reject unknown top-level envelope fields (outside `signed` and `signatures`) and enforce strict bounded metadata file sizes (`MAX_ROOT_BYTES = 256 KiB`, `MAX_TIMESTAMP_BYTES = 128 KiB`, `MAX_SNAPSHOT_BYTES = 256 KiB`, `MAX_TARGETS_BYTES = 512 KiB`) before parsing.
  - Reject missing or mismatched `spec_version` (major version MUST equal `1`) and mismatched `_type`.
  - Caller MUST pass explicit UTC wall-clock time (`now_utc: UnixSeconds`); the pure verifier MUST NEVER read the system clock directly.

### 4.2 Exact Verification Order (Strictly Before Touching Any Binary)

Every client with an embedded TUF verifier (`keepasswm-desktop`, `keepasswm-android`, and `keepasswm-server` / `keepasswm-syncd`; note that `keepasswm-extension` does **not** embed a TUF verifier—see [Section 8.1 Phase 1F](#81-rollout-sequence-overview)) MUST execute the following steps in **exact order** and abort immediately on any error **before** unpacking, moving, registering, or executing any downloaded artifact:

1. **Isolate per-channel local state, load trusted Root anchor & validate genesis-digest cache binding:**
   - **Mandatory per-channel state isolation:** Clients MUST maintain completely **separate local TUF state directories per channel** (for example, `<app-state-dir>/tuf/stable/` vs `<app-state-dir>/tuf/preview/`, with restrictive `0700` permissions on POSIX) so a `preview` update check on a device can **never** collide with, overwrite, or trigger a genesis-mismatch wipe against the `stable` channel's persisted root chain or rollback floors.
   - **Crash-safe atomic state persistence model:** Each channel's persisted TUF state (`{genesis_sha256, root, timestamp?, snapshot?, targets?}`) MUST be persisted as a **single atomic state transition** (for example, a single atomic JSON state file written via temp-file + `fsync` + atomic `rename`, or an equivalent transactional store). This guarantees that updating `root` and clearing rotated operational caches happen atomically together with zero crash window.
   - Every client binary compiles in its channel's pinned genesis `1.root.json` and its exact `SHA-256` digest (`embedded_genesis_sha256`), and MAY additionally embed a newer verified root snapshot on the same genesis chain (`embedded_root`).
   - Before verification, compare the channel's cached `genesis_sha256` against the binary's compiled-in `embedded_genesis_sha256` using constant-time digest comparison:
     - **If the cached `genesis_sha256` differs from or is missing compared to `embedded_genesis_sha256`** (for example, after an emergency full-root replacement under Section 6.3 Subcase C2): **atomically replace** the channel's state record with `{genesis_sha256: embedded_genesis_sha256, root: embedded_genesis_root, timestamp: null, snapshot: null, targets: null}` (wiping all cached `root`, `timestamp`, `snapshot`, and `targets` metadata from the old chain in one atomic write).
     - **If on the same genesis chain (`cached_genesis_sha256 == embedded_genesis_sha256`):** select the higher verified root version `K = max(cached_root.version, embedded_root.version)`. When the binary embeds a newer verified root version than the local cache (`embedded_root.version > cached_root.version`), adopt `embedded_root` and—in that **same single atomic state write**—clear cached `timestamp`, `snapshot`, and `targets` metadata if `timestamp` or `snapshot` `keyids` or `threshold` changed between `cached_root` and `embedded_root` (TUF v1.0.37 §5.3.11) (or clear cached `targets` if only `targets` `keyids`/`threshold` changed).
   - Verify `keyid == sha256(canonical_json(key_obj))` for every key entry in `root(K).signed.keys` (hard-rejecting any mismatch).
2. **Update Root chain sequentially (`K+1 .. N`) with crash-safe cache invalidation:**
   - Fetch `<i>.root.json` sequentially for `i = K+1, K+2, ...` until the repository returns 404 (capped at `MAX_ROOT_ROTATIONS = 32` per update cycle to prevent infinite loops).
   - For each `root(i)`:
     - Verify `root(i).signed._type == "root"` and `root(i).signed.version == i`.
     - Verify `keyid == sha256(canonical_json(key_obj))` for every key entry in `root(i).signed.keys`.
     - Hard-reject any duplicate `keyid` in `root(i).signatures` (Section 2.1).
     - Verify **both** TUF threshold AND mandatory dual-family PQ invariant (`ml-dsa-87/1` + `kpwm-slh-dsa-shake-256s/1`) under **`root(i-1)`'s `root` role**.
     - Verify **both** TUF threshold AND mandatory dual-family PQ invariant (`ml-dsa-87/1` + `kpwm-slh-dsa-shake-256s/1`) under **`root(i)`'s `root` role**.
     - Verify `consistent_snapshot == true`.
     - **Crash-safe atomic persist & cache clear:** Compare `root(i)` against `root(i-1)`. If either `keyids` or `threshold` changed for the `timestamp` or `snapshot` role (TUF v1.0.37 §5.3.11), **atomically persist `root(i)` AND clear cached `timestamp`, `snapshot`, and `targets` metadata (`null`) in the same single atomic state write** (eliminating any crash window between persisting `root(i)` and clearing pre-rotation caches). If only the `targets` role's `keyids` or `threshold` changed, atomically persist `root(i)` and clear cached `targets` in the same write. Otherwise, atomically persist `root(i)` preserving cached operational metadata (TUF v1.0.37 §5.3.8). *(Intermediate historical roots `root(i)` with `i < N` are allowed to be expired so long-offline clients can walk the chain; final expiry is enforced on `root(N)` below.)*
   - **Verify final Root expiry (executes outside the rotation loop, even when `N == K` with zero rotations):** Verify `root(N).signed.expires > now_utc` (TUF v1.0.37 §5.3.10) and abort immediately if expired.
3. **Verify & persist Timestamp (`timestamp.json`):**
   - Fetch `new_timestamp` (`timestamp.json`), verify `_type == "timestamp"`, and hard-reject any duplicate `keyid` in `signatures`.
   - Verify TUF threshold + mandatory dual-family PQ invariant under `root(N)`'s `timestamp` role.
   - Compare against any trusted `cached_timestamp`:
     - If `new_timestamp.version < cached_timestamp.version`, discard and abort (rollback attack, TUF v1.0.37 §5.4.3.1).
     - If `new_timestamp.version == cached_timestamp.version`, **discard `new_timestamp` and retain `cached_timestamp` as `active_timestamp`** (do **not** overwrite the cached timestamp and do **not** exit early).
     - Otherwise (`new_timestamp.version > cached_timestamp.version`, or no `cached_timestamp` exists), select `new_timestamp` as `active_timestamp`. Verify `active_timestamp.meta["snapshot.json"]` is present and includes explicit `version`, `length`, and `hashes.sha256` (mandatory in KeePassWM's strict TUF profile, stricter than generic TUF where `length`/`hashes` are optional). If a trusted `cached_timestamp` exists, verify `active_timestamp.meta["snapshot.json"].version >= cached_timestamp.meta["snapshot.json"].version` (TUF v1.0.37 §5.4.3.2); if a trusted `cached_snapshot` exists, also verify `active_timestamp.meta["snapshot.json"].version >= cached_snapshot.version`.
   - **Unconditional freshness & metadata check (executes for BOTH new and retained equal-version `active_timestamp`):** Always verify `active_timestamp.expires > now_utc` (failing closed on expiry to defeat silent freeze attacks even when a mirror repeatedly serves the same `timestamp.version`, matching `python-tuf`'s `ExpiredMetadataError` behavior), and verify `active_timestamp.meta["snapshot.json"]` includes explicit `version`, `length`, and `hashes.sha256` (and if `cached_snapshot` exists, `active_timestamp.meta["snapshot.json"].version >= cached_snapshot.version`).
   - If `active_timestamp` is newly fetched (`new_timestamp`), atomically persist `active_timestamp` in the channel's local TUF state immediately upon verification (TUF v1.0.37 §5.4.5).
   - **Always continue to Steps 4–7** (including when `new_timestamp.version == cached_timestamp.version`), ensuring an interrupted `snapshot`, `targets`, or artifact download retries cleanly without stalling until the next release or timestamp refresh.
4. **Verify & persist Snapshot (`<S>.snapshot.json`):**
   - Let `expected_snapshot = active_timestamp.meta["snapshot.json"]` and `S = expected_snapshot.version`.
   - **Expiry-checked cached snapshot reuse:** If a trusted `cached_snapshot` exists with `cached_snapshot.version == S` whose stored raw bytes match `expected_snapshot.length` and `expected_snapshot.hashes.sha256` (constant-time digest comparison) and whose signatures satisfy `root(N)`'s `snapshot` threshold + mandatory dual-family PQ invariant:
     - Verify `cached_snapshot.expires > now_utc`; if expired, abort fail-closed (re-fetching identical bytes cannot refresh expiry).
     - Verify `cached_snapshot.meta["targets.json"]` includes explicit `version`, `length`, and `hashes.sha256`, and reuse `cached_snapshot` as `active_snapshot` without re-downloading `<S>.snapshot.json`.
   - **Otherwise (no matching trusted `cached_snapshot`):**
     - Fetch `<S>.snapshot.json` and verify downloaded byte length and `SHA-256` match `expected_snapshot` (constant-time digest comparison).
     - Verify `_type == "snapshot"`, `snapshot.version == S`, and hard-reject any duplicate `keyid` in `signatures`.
     - Verify TUF threshold + mandatory dual-family PQ invariant under `root(N)`'s `snapshot` role.
     - **Fast-forward-safe targets rollback check (TUF v1.0.37 §5.5.5):** Verify `snapshot.meta["targets.json"]` includes explicit `version`, `length`, and `hashes.sha256`. If a trusted `cached_snapshot` exists, verify `snapshot.meta["targets.json"].version >= cached_snapshot.meta["targets.json"].version`. **Verifiers MUST NOT use cached `targets.json`'s version as an independent anti-rollback floor across key rotations**—the authoritative `targets` version floor comes strictly from `cached_snapshot.meta["targets.json"].version`, which is atomically cleared in Step 2 upon `timestamp`/`snapshot` key rotation so clients recover cleanly from fast-forward attacks without requiring an emergency app update. *(Policy v1 uses top-level `targets.json` only; if delegated targets roles are enabled in a future spec version, verifiers MUST additionally enforce TUF v1.0.37 §5.5.5 so no delegated targets entry present in cached `snapshot.meta` disappears and every entry's version is monotonic `>=` cached `snapshot.meta`.)*
     - Verify `snapshot.expires > now_utc`.
     - Atomically persist verified `snapshot.json` as `active_snapshot` in the channel's local TUF state immediately upon verification (TUF v1.0.37 §5.5.7).
5. **Verify & persist Targets (`<T>.targets.json`):**
   - Let `expected_targets = active_snapshot.meta["targets.json"]` and `T = expected_targets.version`.
   - **Expiry-checked cached targets reuse:** If a trusted `cached_targets` exists with `cached_targets.version == T` whose stored raw bytes match `expected_targets.length` and `expected_targets.hashes.sha256` (constant-time digest comparison) and whose signatures satisfy `root(N)`'s `targets` threshold + mandatory dual-family PQ invariant:
     - Verify `cached_targets.expires > now_utc`; if expired, abort fail-closed.
     - In Policy v1, reject unexpected `delegations` blocks in `cached_targets`, and reuse `cached_targets` as `active_targets` without re-downloading `<T>.targets.json`.
   - **Otherwise (no matching trusted `cached_targets`):**
     - Fetch `<T>.targets.json` and verify byte length and `SHA-256` match `expected_targets` (constant-time comparison).
     - Verify `_type == "targets"`, `targets.version == T` (TUF v1.0.37 §5.6.4), and hard-reject any duplicate `keyid` in `signatures`.
     - In Policy v1, reject unexpected `delegations` blocks in `targets.json`. *(If delegations are enabled in a future spec version, verify `keyid == sha256(canonical_json(key_obj))` for every delegated key and enforce mandatory dual-family `threshold >= 2` on every delegated role.)*
     - Verify TUF threshold + mandatory dual-family PQ invariant under `root(N)`'s `targets` role.
     - Verify `targets.expires > now_utc`.
     - Atomically persist verified `targets.json` as `active_targets` in the channel's local TUF state immediately upon verification (TUF v1.0.37 §5.6.6).
   - **Mandatory persistence ordering invariant:** All verified TUF metadata (`root`, `timestamp`, `snapshot`, `targets`) MUST be atomically persisted to local disk by the completion of Step 5—**strictly before** downloading, verifying, installing, replacing, or launching any binary artifact in Step 7. Android self-updates terminate the running process upon package installation, Desktop and Sync Server self-updates swap and relaunch binaries, and interrupted or failed artifact downloads MUST NEVER discard verified operational-key revocations (`root(N+1)`) or anti-rollback metadata version floors.
6. **Verify target path safety, platform, channel, updater compatibility, and anti-downgrade rules:**
   - **Strict target-path validation:** Before lookup or download, validate that the target path is a normalized relative POSIX path matching the expected channel prefix (`stable/<repo>/<version>/<artifact>` or `preview/<repo>/<pr-or-ref>/<artifact>`): non-empty `/`-separated segments using only safe characters (`[A-Za-z0-9._+-]`), MUST NOT start or end with `/`, MUST NOT contain empty segments (`//`), `.` or `..` segments, backslashes (`\`), colons (`:`), NUL bytes, or ASCII control characters (`0x00`–`0x1F`, `0x7F`). Hard-reject any non-conforming target path.
   - Locate the exact validated target path in `active_targets.targets`.
   - Verify `custom.channel`, `custom.repo`, `custom.platform`, and `custom.artifact_kind` match the running client.
   - If `custom.min_updater_version` is present and non-null, parse it strictly as SemVer (rejecting malformed values) and verify `installed_version >= custom.min_updater_version`; if `installed_version < custom.min_updater_version`, refuse automatic installation and return an explicit **`ManualUpdateRequired`** status (never silently ignore).
   - Verify monotonic version floor and `monotonic_build`/`version` consistency per [Section 3.3](#33-canonical-target-custom-metadata-targetsjson) (for updates, BOTH `custom.monotonic_build > installed_monotonic_build` AND `semver(custom.version) > semver(installed_version)`, plus `custom.android_package_id` match and `custom.android_version_code > installed_version_code` on Android; fail closed on any disagreement).
7. **Stream and verify binary artifact before installation (path-safe staging):**
   - **Never derive local staging filenames from untrusted metadata:** Clients MUST NEVER use the metadata target path or basename directly as a local filesystem path. Stream the artifact to a fixed or CSPRNG-generated private staging filename (for example, `staging-<random-hex>.part`) strictly inside the app's private update cache directory (`0700` on POSIX), verifying canonical directory containment before opening or renaming.
   - Enforce a hard streaming byte cap equal to `target.length` (abort immediately and unlink the staging file if bytes received exceed `target.length`).
   - After EOF, verify `bytes_received == target.length` AND constant-time `SHA-256(file) == target.hashes.sha256`.
   - Perform any platform-required outer verification (e.g., Android `PackageManager` archive package ID + signing-certificate lineage check).
   - **Only now** proceed to install, replace, or launch the verified artifact.

---

## 5. Freshness Refresh & Expiry Operations

Consistent with KeePassWM's solo-maintainer operational model ([Section 1.2](#12-solo-maintainer-tuf-deviations--rationale)), `targets.json` uses a **2-year (730-day)** expiry horizon, `snapshot.json` and `timestamp.json` use a **1-year (365-day)** expiry horizon, and **`root.json` uses a 20-year horizon** with **no scheduled Root rotation** and **zero unattended scheduled cron workflows**:

- **Zero unattended scheduled cron workflows:** No GitHub Actions `schedule` (`cron`) workflow may ever hold or invoke signing keys (`targets`, `snapshot`, `timestamp`, or `root`). This prevents GitHub Actions' 60-day inactivity cron disablement from silently bricking updaters during low-touch maintenance periods and eliminates unattended signing attack surface.
- **Release & preview publishing job separation:** Whenever a new `stable` release (or `preview`) is cut, the publishing workflow refreshes all operational metadata automatically across **two separate signing jobs using distinct TUF role keys** (all stored strictly in branch-protected GitHub Environments, **never** as repository-level GitHub Actions secrets):
  1. The approval-gated **`release`** job (or branch-restricted **`preview`** job) signs `targets.json` (2-year expiry) using explicitly injected `targets` secrets only.
  2. A separate downstream freshness-signing job signs `snapshot.json` and `timestamp.json` (1-year expiry, incremented `version` numbers) referencing the newly signed `targets.json` using explicitly injected `snapshot` and `timestamp` secrets only—strictly **forbidding `secrets: inherit`, `toJSON(secrets)`, and any `targets`-secret reference**. Within a shared channel environment (`release` or `preview`), this explicit job-level secret injection isolates the freshness runner from `targets` keys at runtime (backed by protected-branch workflow review and mandatory maintainer approval for `stable`).
- **Optional manual `workflow_dispatch` freshness refresh:** If the maintainer wishes to extend `snapshot.json` and `timestamp.json` expiry during a quiet year without cutting a new binary release (for example, during a periodic security audit), an optional **manual-only `workflow_dispatch`** workflow may re-sign `timestamp.json` and `snapshot.json` with incremented `version` numbers without modifying `targets.json`. For `stable`, this manual workflow MUST require mandatory maintainer approval and MUST explicitly inject only `snapshot` and `timestamp` secrets—strictly **forbidding `secrets: inherit`, `toJSON(secrets)`, and any `targets`-secret reference**, and **never** using repository-level secrets. If environment-ACL isolation from `targets` keys (beyond runtime job-level secret injection within the shared channel environment) is desired for an optional manual `workflow_dispatch` freshness-refresh workflow, a dedicated branch-protected, maintainer-approved manual-refresh environment MUST be used instead of repository-level secrets.
- **Fail-closed expiry & seamless recovery:** Clients MUST always fail closed on expired `timestamp.json`, `snapshot.json`, `targets.json`, or final `root(N).json` (never silently bypassing expiry). If `timestamp.json` or `snapshot.json` ever expires after a full year without a release or manual refresh, cutting a new release or running the optional manual `workflow_dispatch` refresh immediately restores normal updates with no Root rotation and no app update.
- **Clean path for future external users:** Because `timestamp` and `snapshot` remain full TUF v1.0.37 roles with distinct keys separate from `targets`, KeePassWM can switch to shorter expiries and automated freshness refreshes later with zero metadata format or client verifier changes if the project ever expands to external users.

---

## 6. Compromise Recovery & Revocation Procedures

### 6.1 Scenario A — Operational CI Key Compromise (`targets`, `snapshot`, or `timestamp`)

Triggered if a `release`, `preview`, or optional dedicated manual-refresh GitHub Environment secret is suspected exposed or a CI runner is compromised. **Offline Root remains intact; no emergency app update is required.**

Because `targets` signing and `snapshot`/`timestamp` signing run in separate CI jobs using distinct TUF role keys with explicit job-level secret injection (forbidding `secrets: inherit`, `toJSON(secrets)`, and any `targets`-secret reference inside freshness-signing jobs and optional manual `workflow_dispatch` refresh workflows), a runtime runner compromise limited to a freshness-signing job exposes only `snapshot`/`timestamp` keys—never `targets` artifact-signing keys. Within a shared `release` or `preview` environment, workflow-definition integrity is backed by protected-branch workflow review and mandatory maintainer approval for `stable`; where environment-ACL isolation from `targets` keys is desired for an optional manual `workflow_dispatch` freshness-refresh workflow, a dedicated branch-protected, maintainer-approved manual-refresh environment MUST be used instead of repository-level secrets.

1. **Contain:** Immediately disable affected release/refresh workflows and delete/revoke all compromised secrets in the affected GitHub Environment(s) (`release`, `preview`, and/or any dedicated manual-refresh environment).
2. **Generate replacements:** Generate fresh dual-family operational keypairs (`ML-DSA-87` + `SLH-DSA-SHAKE-256s`) for every affected role (`targets`, `snapshot`, and/or `timestamp`; always rotate `timestamp` and `snapshot` as well if any fast-forward attack occurred). Store the new private keys in their respective sanitized, branch-protected GitHub Environment (`release`, `preview`, or dedicated manual-refresh environment—**never** as repository-level secrets) and record the new public keys.
3. **Revoke & rotate via Offline Root:** Unlock the Offline Root keys from the maintainer's encrypted main KeePassWM vault (per [Section 1.2](#12-solo-maintainer-tuf-deviations--rationale) and [Section 2.2](#22-role-definitions-key-custody--environment-separation)) and construct `root(N+1).json`:
   - Increment `version` to `N+1` and refresh `expires` (20-year horizon).
   - Remove the compromised public keys from `keys` and replace the affected role `keyids` with the fresh `ML-DSA-87` and `SLH-DSA-SHAKE-256s` key IDs (`threshold: 2`).
   - Sign `root(N+1).json` with **both** Offline Root keys (`ML-DSA-87` + `SLH-DSA-SHAKE-256s`).
4. **Republish consistent metadata (fast-forward safe):** Publish `<N+1>.root.json`, then re-sign verified clean `targets.json` (in the `targets` signing job of `release`/`preview`), followed by `snapshot.json` and `timestamp.json` (in the separate freshness-signing job) using the new operational keys. Even if the attacker executed a fast-forward attack (e.g., setting `targets.version = 2^53 - 1`), clean recovery metadata can safely resume from clean incremented version numbers (e.g., last known-good version + 1), because clients atomically clear cached `timestamp`, `snapshot`, and `targets` metadata upon verifying the `timestamp`/`snapshot` key rotation in `root(N+1)` (Section 4.2 Steps 2 & 4, TUF v1.0.37 §§5.3.11 & 5.5.5).
5. **Audit & disclose:** Audit all releases and transparency log entries produced during the exposure window, yank any unauthorized artifact, verify clean Git tags via RFC 9980 OpenPGP v6, and publish a transparent security advisory. Existing clients automatically walk `root(N) -> root(N+1)` and reject all signatures from the revoked operational keys.

### 6.2 Scenario B — Single Root Key Family Compromise or Mathematical Break

Triggered if **one** of the two Offline Root keys is exposed (e.g., `ML-DSA-87` private key leaked while `SLH-DSA-SHAKE-256s` remains secret) **or** if a cryptanalytic break compromises one entire PQ algorithm family while the other family remains secure.

Because the mandatory dual-family invariant requires **both** families to verify, **an attacker with only one family STILL cannot forge a valid `root(N+1).json` or release.**

#### Subcase B1 — Single Root Key Leak (Algorithm Family Still Sound)
1. Generate a brand-new replacement keypair in the exposed family (e.g., new `ML-DSA-87` Root key) and store it in the maintainer's encrypted main KeePassWM vault, refreshing the maintainer's existing offline vault backups (per [Section 1.2](#12-solo-maintainer-tuf-deviations--rationale) and [Section 2.2](#22-role-definitions-key-custody--environment-separation)).
2. Construct `root(N+1).json` keeping the intact family's key and replacing the leaked family's key (`threshold: 2`).
3. Sign `root(N+1).json` with **both** the `root(N)` keys (satisfying the old Root threshold) **and** the new replacement key (satisfying `root(N+1)`'s threshold).
4. Publish `<N+1>.root.json` and destroy all copies of the leaked key. Existing clients verify the transition seamlessly without an emergency app update.

#### Subcase B2 — Cryptanalytic Break of an Entire Algorithm Family
1. Keep the unbroken algorithm family active; **never** drop down to single-family verification permanently.
2. Ship a client update across Desktop, Android, Sync Server, and Core adding a newly standardized independent PQ family (e.g., FIPS 206 `FN-DSA` or successor NIST standard) to the verifier's allowed family table.
3. Once clients adopt the new verifier, perform an Offline Root rotation `root(N+1).json` replacing the broken family with the new family (`UnbrokenFamily + NewFamily`, `threshold: 2`), and subsequently move the broken family to **Unsupported** in `rules/crypto-policy.md`.

### 6.3 Scenario C — Full Root Rotation (On-Demand vs Emergency Compromise)

#### Subcase C1 — On-Demand Proactive Root Rotation (Algorithm Upgrade or Horizon Renewal)
There is **no scheduled periodic Root rotation** ([Section 1.2](#12-solo-maintainer-tuf-deviations--rationale)). When the maintainer elects to rotate Root on demand (for example, to adopt a newly standardized PQ scheme/TAP, retire an older algorithm, or renew ahead of the 20-year expiry horizon):

1. Generate a fresh dual-family Root pair (`ML-DSA-87` + `SLH-DSA-SHAKE-256s`, or successor policy-approved dual-family pair) and store it in the maintainer's encrypted main KeePassWM vault + existing offline vault backups (per [Section 1.2](#12-solo-maintainer-tuf-deviations--rationale) and [Section 2.2](#22-role-definitions-key-custody--environment-separation)).
2. Construct `root(N+1).json` referencing the new Root public keys (`threshold: 2`) and fresh 20-year `expires`.
3. Sign `root(N+1).json` with **all four keys** (both `root(N)` keys + both `root(N+1)` keys) so every client verifies continuity under `root(N)` and adopts `root(N+1)`.
4. Publish `<N+1>.root.json`, confirm clients chain cleanly, and securely retire the old `root(N)` private keys.

#### Subcase C2 — Emergency Full Root Compromise (Both Offline Root Families Compromised)
If **both** Offline Root key families are compromised simultaneously, automated TUF root chaining from the compromised `root(N)` can no longer be trusted because an attacker could sign a competing `root(N+1)`.

1. **Halt & advise:** Immediately pause all release distribution channels and publish an out-of-band security advisory signed with any unaffected secondary verification identity (e.g., hardware-backed Git/OpenPGP identity and GitHub Security Advisory).
2. **Generate clean genesis trust anchor:** On a clean, verified maintainer workstation (isolated from CI/GitHub), generate a brand-new genesis `1.root.json` (20-year horizon) with fresh `ML-DSA-87` and `SLH-DSA-SHAKE-256s` Offline Root keys and fresh operational keys for `stable` and `preview`.
3. **Ship emergency re-pinned releases:** Publish an emergency update for **Desktop, Android, and Sync Server** embedding the new genesis `1.root.json` and its compiled-in `SHA-256` digest (`embedded_genesis_sha256`). Per [Section 4.2 Step 1](#42-exact-verification-order-strictly-before-touching-any-binary), when a client running the emergency release detects that its locally cached `genesis_sha256` differs from (or is missing compared to) `embedded_genesis_sha256`, it atomically wipes all cached `root`, `timestamp`, `snapshot`, and `targets` metadata from the compromised chain and bootstraps cleanly from the new compiled-in genesis `1.root.json`. *(For `keepasswm-extension`, which does not embed a TUF verifier, republish its external TUF manifest under the new genesis root for manual/auditor/CI verification.)*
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

Migration from deprecated signing mechanisms (Desktop standalone Ed25519 manifests; Android / Server / Extension unsigned SHA-256 release checksums) MUST preserve smooth upgrades for existing installations while completing well ahead of the **31 December 2027** NIST disallowance deadline for `<384-bit` ECC.

### 8.1 Rollout Sequence Overview

| Phase | Repository | Deliverable | Compatibility & Cutover Guarantee |
| :--- | :--- | :--- | :--- |
| **Phase 1A** | **`keepasswm-core`** | Implement pure deterministic TUF v1.0.37 + TAP 21 v1 (`ml-dsa-87/1`) + KeePassWM TAP 9 (`kpwm-slh-dsa-shake-256s/1`) dual-family PQ verifier module (`release_verify`, `#![forbid(unsafe_code)]`, caller-supplied `now_utc`, OLPC Canonical JSON via `serde_json::Serializer::with_formatter`) with shared positive & negative test vectors in `cases/release-verify/` (Section 8.2), exposed via `kpwm_core_call`. | Zero breaking change to existing `merge.*` or `sync.*` C ABI operations. |
| **Phase 1B** | **Offline Root & CI Bootstrap** | Maintainer generates Offline Root (`ML-DSA-87` + `SLH-DSA-SHAKE-256s`, 20-year horizon) for `stable` and `preview` and stores them in the maintainer's encrypted main KeePassWM vault + existing offline vault backups per [Section 1.2](#12-solo-maintainer-tuf-deviations--rationale) and [Section 2.2](#22-role-definitions-key-custody--environment-separation); generates RFC 9980 OpenPGP v6 key via `sq`; configures channel-isolated GitHub Environments **`release`** (`stable`, mandatory maintainer required reviewers) and **`preview`** (`preview`, branch-restricted), with separate CI signing jobs and distinct TUF role keys for `targets` (2-year expiry) vs `snapshot`/`timestamp` (1-year expiry), **zero unattended scheduled cron workflows**, and optional manual-only `workflow_dispatch` freshness refresh strictly isolated from `targets` keys. | Purely additive publishing alongside existing release assets; freshness-signing steps never load `targets` keys. |
| **Phase 1C** | **`keepasswm-desktop`** | **Step 1 (Dual-sign bridge):** CI publishes **both** legacy Ed25519 manifest AND TUF dual-family PQ bundle. Ship transitional Desktop bridge release(s) linking `keepasswm-core`'s TUF verifier (signed by both Ed25519 and TUF) so existing Desktop users upgrade seamlessly.<br>**Step 2 (Cutover):** Desktop updater switches to mandatory TUF dual-family PQ verification (fail-closed if TUF invalid/missing); CI keeps dual-signing for 1–2 transitional releases.<br>**Step 3 (Retire Ed25519 & preserve bridge/manual path):** Stop publishing Ed25519 manifests on *new* releases and remove Ed25519 verifier code well before 31 Dec 2027, while **keeping the final dual-signed bridge release and its Ed25519 manifest permanently available on GitHub Releases** (and documenting the manual-upgrade path via GitHub Releases + RFC 9980 OpenPGP v6 / TUF verification for any installation older than the bridge release). | Seamless in-app upgrade for installations updating via the bridge release; documented manual-upgrade path for older installations after Ed25519 retirement. |
| **Phase 1D** | **`keepasswm-android`** | **Step 1 (Updater + Lineage):** Integrate `keepasswm-core` TUF dual-family PQ verifier into `ModernAppUpdater` (verifying TUF bundle + exact SHA-256/size before APK handoff) and update `ModernAppUpdater`'s exact-signing-certificate check to support Android signing-key **rotation lineage** (`SigningInfo.getSigningCertificateHistory()` / proof-of-rotation).<br>**Step 2 (CI dual-channel TUF):** Update `modern-ui-sign.yml` to publish TUF dual-family PQ metadata using channel-isolated **`release`** (`stable`, mandatory maintainer approval) and **`preview`** (`preview`, branch-restricted) environments with separate `targets` vs `snapshot`/`timestamp` signing jobs and distinct TUF role keys (zero unattended crons), plus RFC 9980 signatures & attestations.<br>**Step 3 (Future Android 17 `v3.2`):** When Android 17 APK Signature Scheme `v3.2` (hybrid `ML-DSA-65/87`) is broadly deployed, rotate the APK outer signing key with proof-of-rotation lineage while TUF PQ verification continues protecting all Android versions. | Existing Android installs update cleanly via `PackageManager`; new installs enforce TUF PQ verification before installing APKs; future v3.2 APK key rotation works without uninstall/reinstall. |
| **Phase 1E** | **`keepasswm-server` (`keepasswm-syncd`)** | Embed `keepasswm-core`'s Layer 1 pure Rust `release_verify` crate directly inside `keepasswm-server-update` (as authorized by [`AGENTS.md`](../AGENTS.md#architecture--module-rules) and [`rules/crypto-policy.md` Section 5.1](crypto-policy.md#51-architectural-decision-option-a-two-layer-core-unification-in-keepasswm-core)), verifying `stable` TUF dual-family PQ metadata + artifact SHA-256/size before atomically swapping the `keepasswm-syncd` binary. | Replaces HTTPS + unsigned SHA-256 checksum self-updates with full offline-rooted PQ verification. |
| **Phase 1F** | **`keepasswm-extension`** | Publish external `stable` and `preview` TUF dual-family PQ manifests covering `.crx`, `.xpi`, `updates.xml`, and source archives, alongside RFC 9980 OpenPGP v6 `.asc` signatures and transparency attestations. The extension does **not** embed a TUF verifier; retain existing Chromium CRX3 outer key (preserving extension ID and Desktop native-messaging allowlist) and Mozilla AMO `.xpi` signing under [`rules/crypto-policy.md` Section 4.4](crypto-policy.md#44-platform-imposed-classical-wrappers-explicit-policy-exceptions). | Zero breakage for browser extension IDs, auto-updates, or Desktop native messaging; external TUF manifest supports **independent manual, auditor, and CI verification only** (browser auto-updates check CRX3 / Mozilla signatures only, recorded as a residual risk in `rules/crypto-policy.md` §4.4). |

### 8.2 Verification Test Matrix Required for Phase 1A (`keepasswm-core`)

Before any client enables TUF verification in production, `keepasswm-core`'s `cases/release-verify/` shared vector suite MUST include deterministic **positive and negative** test vectors covering all of the following:

1. **Deterministic OLPC Canonical JSON, TAP 21 v1 (`ml-dsa-87/1`), & KeePassWM extension (`kpwm-slh-dsa-shake-256s/1`) encoding vectors:**
   - Positive vectors verifying `keepasswm-core`'s `serde_json::Serializer::with_formatter` OLPC Canonical JSON serialization byte-for-byte against `securesystemslib` / `python-tuf` reference outputs (escaping **only** `"` and `\`, emitting literal LF `0x0A` bytes verbatim inside multi-line PEM `keyval.public` strings), exact `keyid` computation over multi-line RFC 9881 (`id-ml-dsa-87`) and RFC 9909 (`id-slh-dsa-shake-256s`) PEM SPKI `keyval.public` strings containing `0x0A` newlines, and valid signatures over the exact 68-byte pre-signing byte string (`0x74 || 0x75 || 0x66 || 0x01 || SHA-512(canonical_json(signed))`) with empty context `""` -> **ACCEPT**.
   - Negative vectors rejecting `keyid`s or signed bytes computed with standard RFC 8259 `\n`-escaped PEM newlines (e.g., default `serde_json` escaping instead of raw `0x0A`), signatures computed over raw canonical JSON without the TAP 21 prefix/SHA-512 pre-hash, wrong version byte (e.g., `0x02`), unsupported scheme version (`ml-dsa-87/2`, `kpwm-slh-dsa-shake-256s/2`, leading zero `/01`), non-empty FIPS 204/205 context, `HashML-DSA`/`HashSLH-DSA`, mismatched SPKI OID vs `scheme`, or malformed PEM/DER -> **REJECT**.
2. **Dual-family multi-signature enforcement:**
   - Valid `ML-DSA-87` signature alone (missing `SLH-DSA-SHAKE-256s`) -> **REJECT**.
   - Valid `SLH-DSA-SHAKE-256s` signature alone (missing `ML-DSA-87`) -> **REJECT**.
   - Two valid `ML-DSA-87` signatures from two distinct keys (same family) -> **REJECT**.
   - Two valid `SLH-DSA-SHAKE-256s` signatures from two distinct keys (same family) -> **REJECT**.
3. **Duplicate `keyid` hard-rejection:** Duplicate `keyid` entries anywhere in the `signatures` array (even when all required distinct signatures are also present) -> **REJECT** (Section 2.1).
4. **Expiry / freeze rejection & equal-timestamp retry:**
   - Expired `timestamp.json`, expired `snapshot.json`, expired `targets.json`, or expired final `root(N).json` (including when `N == K` with zero rotations) -> **REJECT**.
   - **Equal `timestamp.version` + expired (`cached_timestamp.expires <= now_utc`):** Mirror serves a `timestamp.json` with `new_timestamp.version == cached_timestamp.version` after `cached_timestamp` has expired -> **REJECT** (silent freeze defense; MUST fail closed rather than exiting cleanly).
   - **Equal `timestamp.version` + fresh (`cached_timestamp.expires > now_utc`) after interrupted download:** Client previously persisted `timestamp.json` (and optionally `snapshot.json`/`targets.json`) before an interrupted `snapshot`, `targets`, or binary artifact download, then retries while the mirror still serves the same `timestamp.version` -> discards `new_timestamp`, retains unexpired `cached_timestamp`, and continues cleanly through Steps 4–7 (reusing cached `snapshot`/`targets` only when version, length, SHA-256, signatures, and `expires > now_utc` all hold; **REJECT**ing if cached `snapshot` or `targets` has expired) -> **ACCEPT**.
5. **Metadata rollback rejection (TUF v1.0.37 §§5.3.5, 5.4.3, 5.5.5):** Version rollback on `root` (`version != i`), `timestamp` (`version < cached_timestamp.version`), `snapshot` (`timestamp.meta["snapshot.json"].version < cached_timestamp.meta["snapshot.json"].version` or `< cached_snapshot.version`), or `targets` (`snapshot.meta["targets.json"].version < cached_snapshot.meta["targets.json"].version`) -> **REJECT**.
6. **Fast-forward attack recovery & interrupted-rotation crash recovery:**
   - **Fast-forward recovery:** Client persists attacker-fast-forwarded operational metadata (e.g., `timestamp.version = 2^53 - 1`, `snapshot.version = 2^53 - 1`, `targets.version = 2^53 - 1`), then receives valid `root(N+1)` rotating `timestamp`/`snapshot`/`targets` keys and clean recovery metadata (e.g., `targets.version = 42`) -> **ACCEPT** (cached operational floors atomically cleared on key rotation; cached `targets.json` version does NOT block recovery).
   - **Interrupted rotation recovery:** Process terminates immediately after `root(i)` (which rotated `timestamp`/`snapshot` keys) is atomically persisted; next run starts at `K = i` with zero further rotations and receives clean recovery metadata (`targets.version = 42`) -> **ACCEPT** (no stale pre-rotation operational caches survive the crash).
7. **Target monotonic version & updater compatibility:** Target `monotonic_build` / `android_version_code` downgrade (`<=` installed version on update) -> **REJECT**; disagreement/inversion between `custom.monotonic_build` and `custom.version` (e.g., higher `monotonic_build` with lower/equal SemVer or vice versa) -> **REJECT**; `custom.min_updater_version` greater than `installed_version` -> refuse auto-install with `ManualUpdateRequired` (and malformed `min_updater_version` or `version` -> **REJECT**).
8. **Channel & local-state isolation:** Cross-channel replay (`preview` metadata or `preview` target fed to a `stable` verifier) -> **REJECT**; separate `stable` and `preview` local state directories ensure a `preview` check never alters or wipes `stable` state.
9. **Target path traversal & staging safety:** Target paths containing `..`, `.`, leading/trailing `/`, empty segments (`//`), `\`, `:`, NUL, or control characters -> **REJECT**; local staging file path is never derived from metadata target path.
10. **Artifact integrity:** Artifact size mismatch (short or exceeding `target.length`) or `SHA-256` digest mismatch -> **REJECT**.
11. **Root chaining & key ID integrity:** Root chain gap (`1.root.json` -> `3.root.json` skipping `2.root.json`), invalid `root(N-1)` signature on `root(N)`, invalid `root(N)` self-signature, or `keyid != sha256(canonical_json(key_obj))` -> **REJECT**.
12. **Strict parser invariants:** Malformed JSON, duplicate JSON keys, floating-point numbers, oversized metadata, unexpected v1 `delegations` block, or non-canonical signed payload mutation -> **REJECT**.

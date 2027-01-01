# KeePassWM Ecosystem Cryptographic Policy

- **Document:** Ecosystem Cryptographic Policy (`crypto-policy`)
- **Policy version:** `1` (`POLICY_VERSION = 1`)
- **Normative timeline baseline:** NIST 30 December 2026 cryptographic transition timelines (superseding NIST SP 800-131A Rev. 3 and NIST IR 8547)
- **Applies to:** All KeePassWM repositories and components — [`wmdanor/keepasswm-core`](https://github.com/wmdanor/keepasswm-core), [`wmdanor/keepasswm-desktop`](https://github.com/wmdanor/keepasswm-desktop), [`wmdanor/keepasswm-android`](https://github.com/wmdanor/keepasswm-android), [`wmdanor/keepasswm-extension`](https://github.com/wmdanor/keepasswm-extension), and the KeePassWM sync server (`keepasswm-server` / `keepasswm-syncd`).
- **Companion specification:** [`rules/release-signing.md`](release-signing.md) (Agile Multi-Signature Release Signing Specification v1).

---

## 1. Scope & Core Security Principles

This document defines the binding cryptographic algorithm policy, transition deadlines, enforcement behavior, platform-imposed exceptions, and ecosystem unification architecture across all KeePassWM software.

1. **Quantum-resilient by default:** New cryptographic identities, transport handshakes, and release signing pipelines MUST use standardized post-quantum or hybrid post-quantum primitives wherever peer or platform support exists, defending against both harvest-now-decrypt-later (HNDL) traffic capture and cryptanalytically relevant quantum computers (CRQCs).
2. **No silent fallback or downgrade:** Clients, servers, and verifiers MUST NEVER silently downgrade a connection, pinned host key, signature verification, or key exchange from a higher policy tier to a weaker one. Any downgraded algorithm negotiation or pinned-key tier regression MUST fail closed unless the user completes an explicit, informed confirmation flow (and **Unsupported** algorithms MUST never be overridable in normal UI).
3. **Explicit UI visibility for weak algorithms:** Whenever a user encounters or configures a **Deprecated** or **Unrecommended** algorithm (such as a legacy SSH key, KEX, or vault KDF), the UI MUST display a clear, actionable warning naming the algorithm tier and recommended replacement.
4. **Built-in and proven libraries first:** KeePassWM MUST NEVER hand-write cryptographic primitives, key parsers, signature encodings, or custom cryptographic protocols. Every repository MUST use the standard library, platform crypto APIs, or audited, actively maintained, license-compatible cryptographic libraries (for example: RustCrypto / FIPS 204 & 205 crates, Botan, OpenSSL, OpenSSH, Sequoia PGP, and standard TUF implementations).
5. **Cryptographic agility:** Protocols, key metadata, and verification logic MUST identify algorithms explicitly by standardized scheme identifiers so algorithms can be added, deprecated, or retired cleanly without wire-format redesign.

---

## 2. Normative Transition Timelines (NIST 30 December 2026 Baseline)

KeePassWM anchors its ecosystem deprecation and removal schedule to **NIST's 30 December 2026 cryptographic transition timelines** (which supersede NIST SP 800-131A Rev. 3 and NIST IR 8547):

| Algorithm Class | Examples | NIST Status (as of 30 Dec 2026) | NIST Disallowed After | KeePassWM Enforcement Posture |
| :--- | :--- | :--- | :--- | :--- |
| **ECC <384-bit** | `Ed25519`, `Curve25519` / `X25519` (standalone network KEX), NIST `P-256` (`secp256r1`) | **Deprecated now** | **31 December 2027** (signing & new key establishment) | **Deprecated** immediately across SSH, standalone release signing, and network KEX. Warn in UI; block silent downgrade; complete release-signing migration well before 31 Dec 2027. |
| **Other quantum-vulnerable public-key algorithms** | `RSA >= 2048-bit`, `ECC >= 384-bit` (`P-384`, `P-521`) | Acceptable until 31 Dec 2028; **Deprecated after 31 December 2028** | **31 December 2032** | `RSA >= 3072-bit` (`rsa-sha2-512` preferred; `rsa-sha2-256` transitional) and `P-384`/`P-521` are **Acceptable** strictly as transitional fallbacks when a peer lacks PQ support (with all `RSA 2048-bit` keys already **Deprecated** for SSH regardless of SHA-2 hash); classical P-384/P-521 KEX is **Unrecommended**. Target full PQ migration before 31 Dec 2028. |
| **Post-quantum & hybrid public-key algorithms** | `ML-DSA` (FIPS 204), `SLH-DSA` (FIPS 205), `ML-KEM` (FIPS 203) hybrid KEX, OpenSSH hybrid PQ keys, RFC 9980 OpenPGP v6 | **Approved / Recommended** | N/A | **Recommended** default for all new keys, handshakes, and release signing. |
| **256-bit symmetric ciphers, MACs, hashes & memory-hard KDFs** | `AES-256`, `ChaCha20`, `Twofish-256`, `SHA-256` / `SHA-384` / `SHA-512` / `SHA3-256`, `HMAC-SHA256`, `Argon2id` | **Acceptable through 2033+** | N/A (2033+) | **Recommended** (or **Acceptable** for `Argon2d`). Maintains >= 128-bit post-quantum security margin under Grover's algorithm. |
| **Broken / weak legacy primitives** | `DSA` (`ssh-dss`), `SHA-1` (`ssh-rsa`, `HMAC-SHA1`, TLS SHA-1), `MD5`, `RSA < 2048-bit`, finite-field DH, TLS < 1.2 | **Disallowed** | Already disallowed | **Unsupported** — hard-rejected everywhere (except the narrowly scoped external `zsync` delta exception in Section 4.7). |

---

## 3. Five-Tier Policy Classification & Enforcement Rules

Every cryptographic algorithm or mechanism across KeePassWM is assigned to exactly one of five tiers:

| Tier | New Generation / Default | Runtime Acceptance | UI & Diagnostics Behavior | Downgrade Policy |
| :--- | :--- | :--- | :--- | :--- |
| **Recommended** | **Default** for all new keys, connections, vaults, and release pipelines. | Accepted silently. | Normal status (may display PQ / security badge). | Preferred target; never downgrade silently away from this tier. |
| **Acceptable** | Allowed only when a peer or platform cannot use a **Recommended** option, or for quantum-safe symmetric/local-IPC baselines. | Accepted. | No error; optional informational note when acting as a transitional fallback. | Must not silently downgrade to **Unrecommended**, **Deprecated**, or **Unsupported**. |
| **Unrecommended** | **MUST NOT** be the default for new generation or new configurations. | Accepted for compatibility with existing vaults or legacy peers. | **MUST show a clear UI warning** explaining the weakness and the recommended upgrade path. | Must never be selected silently over **Recommended** or **Acceptable**. |
| **Deprecated** | **MUST NOT** be offered for new key generation by default; existing KeePassWM mechanisms in this tier are active migration targets. | Accepted temporarily for legacy interop or during active migration windows. | **MUST show a prominent UI warning** citing deprecation and concrete migration guidance. | **MUST block silent fallback/downgrade** into this tier. Scheduled for removal before applicable NIST disallowance deadlines. |
| **Unsupported** | **Forbidden** (cannot be generated or configured). | **Hard-rejected** (connection, import, or verification fails closed). | Clear error explaining why the algorithm is rejected and how to upgrade the peer/artifact. | No silent fallback and no bypass toggle in normal UI. |

---

## 4. Domain-Specific Cryptographic Standards

### 4.1 SSH Host & User Keys

Applies to SSH sync connections (both `kpwm-sync-v1` over SSH and plain SFTP), client key generation, host-key pinning, and Sync Server SSH transport (host `sshd` default and future opt-in built-in Rust SSH listener in `keepasswm-server`).

| Tier | Algorithms | Enforcement & Guidance |
| :--- | :--- | :--- |
| **Recommended** | `ssh-mldsa87-p384` *(preferred default for all new keys)*, `ssh-mldsa44-ed25519` | Requires OpenSSH 10.6+ / 10.7+ hybrid PQ key support. `ssh-mldsa87-p384` is the default for new KeePassWM device keys and server host keys; `ssh-mldsa44-ed25519` is also Recommended where compact keys or peer constraints apply. |
| **Acceptable** | `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`, `rsa-sha2-512` (`>= 3072-bit`), `rsa-sha2-256` (`>= 3072-bit`, *transitional*) | Transitional algorithms permitted when the remote SSH server does not yet support OpenSSH 10.6+/10.7+ hybrid PQ keys. Because RFC 8332 decouples the RSA signature hash from modulus size, both `rsa-sha2-512` and `rsa-sha2-256` with `>= 3072-bit` moduli are **Acceptable (Transitional)**, with `rsa-sha2-512` (`>= 3072-bit`) preferred. |
| **Deprecated** | `ssh-ed25519`, `ecdsa-sha2-nistp256`, `rsa-sha2-512` (`2048-bit`), `rsa-sha2-256` (`2048-bit`) | **Warn prominently in UI** (deprecated under NIST 30 Dec 2026 guidance; disallowed after 31 Dec 2027 for `<384-bit` ECC; all `2048-bit` RSA SSH keys are **Deprecated** regardless of RFC 8332 SHA-2 hash, matching Section 2). **Block silent downgrade** from a pinned higher-tier key. Do not offer as default for newly generated keys. |
| **Unsupported** | `ssh-dss` (DSA), `ssh-rsa` (SHA-1 signatures), RSA `< 2048-bit`, SK/cert wrappers over banned base algorithms | **Hard-reject** on both host-key verification and user-key import/authentication. |

**Key-Attribute, Wrapper & Host-Key Pinning Rules:**
- **RFC 8332 RSA evaluation:** Policy evaluation MUST inspect both the negotiated RFC 8332 signature algorithm and the actual RSA modulus size (`< 2048-bit` or `ssh-rsa` SHA-1 -> **Unsupported**; `2048-bit` with `rsa-sha2-256` or `rsa-sha2-512` -> **Deprecated**; `>= 3072-bit` with `rsa-sha2-256` or `rsa-sha2-512` -> **Acceptable (Transitional)**, preferring `rsa-sha2-512`).
- **FIDO2/SK (`sk-*`) and OpenSSH Certificate (`*-cert-v01@openssh.com`) wrappers:** Non-banned FIDO2/security-key (`sk-*`) and OpenSSH certificate (`*-cert-v01@openssh.com`) wrappers inherit the policy tier of their underlying signature algorithm(s). For OpenSSH certificates, **both** the subject/user key algorithm **and** the CA signing algorithm MUST be evaluated, and the certificate's effective policy tier is the **lower (weaker)** of the two (hard-rejecting immediately if either is **Unsupported**).
- **Host-key pinning & downgrade protection:** Clients pin the server host key fingerprint **and** key algorithm type on first trusted connection (TOFU or explicit out-of-band fingerprint entry).
- If a previously pinned host presents a key of a lower policy tier (e.g., `ssh-ed25519` where `ssh-mldsa87-p384` was pinned), the client MUST treat this as a host-key mismatch and abort the connection without transmitting credentials or vault data.
- Clients MUST honor `server-sig-algs` strictly within the allowed policy set and MUST NEVER fall back silently to `ssh-rsa` (SHA-1) or a weaker key type.

### 4.2 SSH Key Exchange (KEX)

Applies to all SSH sync and SFTP transports across Desktop, Android, Core, and Sync Server.

| Tier | Algorithms | Enforcement & Guidance |
| :--- | :--- | :--- |
| **Recommended** | `mlkem768x25519-sha256`, `mlkem1024nistp384-sha384` | Standardized FIPS 203 hybrid post-quantum KEX; listed first in client and server KEX proposal order. |
| **Acceptable** | `sntrup761x25519-sha512` *(and `sntrup761x25519-sha512@openssh.com`)* | Transitional hybrid post-quantum KEX permitted when talking to OpenSSH servers prior to ML-KEM support. |
| **Unrecommended** | `ecdh-sha2-nistp384`, `ecdh-sha2-nistp521` | Classical-only ECDH lacks HNDL protection. Permitted only when the remote server offers no PQ KEX; **MUST warn in UI** and MUST NEVER be preferred over any available PQ KEX. |
| **Deprecated** | `curve25519-sha256` *(and `curve25519-sha256@libssh.org`)*, `ecdh-sha2-nistp256` | Classical `<384-bit` ECC KEX (disallowed by NIST for new key establishment after 31 Dec 2027). **Warn prominently in UI**, block silent downgrade when PQ KEX was previously negotiated for the host, and remove prior to 31 Dec 2027. |
| **Unsupported** | Finite-field Diffie-Hellman (`diffie-hellman-group1-sha1`, `diffie-hellman-group14-sha1`, `diffie-hellman-group14-sha256`, `diffie-hellman-group16-sha512`, `diffie-hellman-group18-sha512`, `diffie-hellman-group-exchange-*`) | **Hard-reject**; omit from KEX proposals and fail closed if the server only offers finite-field DH. |

### 4.3 Application & Release Signing

Full normative specification is defined in [`rules/release-signing.md`](release-signing.md).

| Tier | Mechanism | Enforcement & Guidance |
| :--- | :--- | :--- |
| **Recommended** | **TUF v1.0.37 + TAP 21** with **mandatory dual-family PQ multi-signature** (`ML-DSA-87` [FIPS 204] **AND** `SLH-DSA-SHAKE-256s` [FIPS 205]) + Offline Root + short-lived Timestamp/Snapshot + **RFC 9980 OpenPGP v6** (`ML-DSA-87+Ed448`, `ML-DSA-65+Ed25519`, `SLH-DSA-SHAKE-256s`) detached/tag signatures + append-only transparency log (Sigstore Rekor / GitHub immutable attestations) and/or RFC 3161 trusted timestamps | Target standard across all five KeePassWM repositories. Requires **both** independent PQ families (lattice + hash-based) to verify; never "any 1 of 2" and never two keys from the same family. |
| **Deprecated** | Standalone `Ed25519` release manifests *(current Desktop updater)*; HTTPS + unsigned `SHA-256` checksums only *(current Android, Sync Server, and Extension release artifacts)* | **Active migration targets.** Retained strictly during the zero-breakage transitional rollout defined in [`rules/release-signing.md`](release-signing.md#8-zero-breakage-transitional-rollout-plan) and retired ahead of the 31 Dec 2027 NIST disallowance deadline. |
| **Unsupported** | Unsigned binaries without out-of-band integrity, `SHA-1`/`MD5` release digests, single-family online-only signing without Offline Root separation | **Hard-reject.** |

### 4.4 Platform-Imposed Classical Wrappers (Explicit Policy Exceptions)

Certain operating systems, browsers, and web authentication standards mandate classical outer signatures or algorithm negotiations outside KeePassWM's control. Each exception below is **strictly scoped to the platform-imposed boundary** and carries a binding compensating control:

| Platform Boundary | Imposed Classical Constraint | Policy Classification | Mandatory Compensating Control & Evolution Path |
| :--- | :--- | :--- | :--- |
| **Android `<= 16` `PackageManager`** | Enforces RSA / ECDSA outer APK signatures (APK Signature Scheme v2 / v3 / v3.1). | **Scoped Platform Exception** | 1. Layer independent **TUF dual-family PQ (`ML-DSA-87` + `SLH-DSA-SHAKE-256s`) verification** inside `ModernAppUpdater` before invoking Android package installation.<br>2. Update the in-app updater's exact-signing-certificate check to support Android signing-key **rotation lineage** (`SigningInfo.getSigningCertificateHistory()` / proof-of-rotation) so migrating to **Android 17 APK Signature Scheme v3.2** (hybrid `ML-DSA-65` / `ML-DSA-87`) preserves seamless self-updates. |
| **Chromium CRX3 Packaging** | CRX3 format hardcodes RSA-2048 or ECDSA P-256 outer signatures; the Chromium extension ID is cryptographically derived from the CRX public key (rotating the CRX key changes the extension ID and breaks Desktop native-messaging allowlisting). | **Scoped Platform Exception** | Keep the stable CRX3 key exclusively for Chromium outer packaging and extension ID continuity; layer an **external TUF dual-family PQ manifest** + RFC 9980 OpenPGP v6 signatures covering `.crx`, `updates.xml`, and source archives. |
| **Firefox AMO / XPI Packaging** | Mozilla signs distributed `.xpi` packages using Mozilla's PKCS#7 / COSE signing infrastructure. | **Scoped Platform Exception** | Layer an **external TUF dual-family PQ manifest** + RFC 9980 OpenPGP v6 signatures covering `.xpi` artifacts and source archives for independent verification prior to installation. |
| **Website-Negotiated WebAuthn Passkeys** | Relying Parties (websites) dictate permitted COSE signature algorithms in `publicKey.pubKeyCredParams`. | **Scoped Protocol Exception** | When creating a passkey, KeePassWM MUST select the strongest algorithm accepted by the RP in preference order: **`ES384` (COSE `-35`) / `ES512` (COSE `-36`) / `RSA >= 3072-bit` (`PS384`/`PS512`/`RS384`/`RS512`)** first (and standardized PQ WebAuthn COSE algorithms once published and accepted by RPs). Fall back to **`ES256` (`-7`)** or **`EdDSA` (`-8`)** strictly when the RP offers no higher-tier algorithm; never silently downgrade when the RP accepts a preferred algorithm. |

### 4.5 Vault Encryption & KDFs (KDBX4)

Applies to `.kdbx` vault creation, opening, saving, and password-health / vault-security auditing across Desktop and Android.

| Tier | Algorithms | Enforcement & Guidance |
| :--- | :--- | :--- |
| **Recommended** | **Ciphers:** `AES-256-CBC`, `ChaCha20`, `Twofish-256` (all with KDBX4 Encrypt-then-MAC `HMAC-SHA256`)<br>**KDF:** `Argon2id`<br>**Header / Block Integrity:** `HMAC-SHA256`, `SHA-256` | Default for all new vaults (`AES-256` or `ChaCha20` + `Argon2id` with calibrated memory/iteration parameters). Maintains >= 128-bit post-quantum security through 2033+. |
| **Acceptable** | **KDF:** `Argon2d` | Accepted for existing KDBX4 vaults; new vaults default to `Argon2id` for side-channel resistance. |
| **Unrecommended** | **KDF:** `AES-KDF` (KDBX3 / KDBX4 legacy compatibility) | Permitted to open existing vaults for KeePass interoperability; MUST NOT be default for new vaults; warn in vault security settings and recommend migrating to `Argon2id`. |
| **Unsupported** | Unauthenticated ciphertext (skipped/broken KDBX4 header or block HMAC verification), KDBX 1.x `.kdb` for sync | **Hard-reject** on sync and fail closed on any HMAC/integrity mismatch. |

### 4.6 Browser-to-Desktop Local IPC (`NaCl box`)

Applies to the native messaging protocol between `keepasswm-extension` and `keepasswm-desktop` (`keepassxc-proxy` stdio pipe).

| Tier | Mechanism | Enforcement & Future Review Status |
| :--- | :--- | :--- |
| **Acceptable** *(Needs future cryptographic review)* | **KeePassXC Browser Protocol (`NaCl box`: `X25519` + `XSalsa20-Poly1305`)** via `tweetnacl` (Extension) and Botan (Desktop) | **Acceptable** because the session is strictly **local-only** over OS native-messaging stdio pipes on the same host (never traverses any network, eliminating network HNDL exposure) and preserves full interoperability with the KeePassXC browser protocol.<br>**Governance flag — Needs future cryptographic review:** Schedule a dedicated post-migration cryptographic review to evaluate an optional, backwards-compatible KeePassWM-negotiated hybrid post-quantum session key upgrade (e.g., `ML-KEM-768 + X25519`) once higher-risk network and release-signing migrations are complete. |

### 4.7 Transport TLS & Cryptographic Hashing

Applies to HTTPS API calls (GitHub release checks, update downloads, favicon fetches, cloud/WebDAV sync where applicable) and internal digest computation across all repositories.

#### Transport TLS

| Tier | Protocol & Key Exchange / Ciphers | Enforcement & Guidance |
| :--- | :--- | :--- |
| **Recommended** | **TLS 1.3** with hybrid post-quantum key exchange (`X25519MLKEM768`, `SecP384r1MLKEM1024`) and AEAD ciphers (`TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256`) | Default for all outbound HTTPS traffic whenever supported by the platform TLS stack and remote endpoint. |
| **Acceptable** | **TLS 1.2** with forward-secret ECDHE + AEAD (`ECDHE-*-AES256-GCM-SHA384`, `ECDHE-*-CHACHA20-POLY1305`) | Permitted strictly as a fallback when a remote endpoint does not support TLS 1.3. Never silently downgrade a pinned TLS 1.3 endpoint. |
| **Unsupported** | TLS 1.0, TLS 1.1, SSLv3, RC4, 3DES, CBC-mode SHA-1 ciphersuites, NULL/anonymous/export ciphers, disabled certificate or hostname verification | **Hard-reject.** Certificate validation MUST NEVER be disabled for update checks, downloads, or sync. |

#### Cryptographic Hashing

| Tier | Algorithms | Enforcement & Guidance |
| :--- | :--- | :--- |
| **Recommended** | `SHA-256`, `SHA-384`, `SHA-512`, `SHA3-256` *(and `SHAKE256` internally within FIPS 204/205)* | Required for all integrity digests, TUF metadata/artifact hashes, `kpwm-entry-digest-v1`, `VaultHash`, and commitment hashes. |
| **Unsupported** | `SHA-1`, `MD5`, `MD4` | **Banned** everywhere.<br>**Single narrowly scoped exception:** External `zsync` delta block checksums mandated by the upstream `.zsync` file format may be used solely as a transport-optimization hint to locate unchanged blocks, **provided** final assembled file integrity is strictly superseded and verified against a cryptographically signed `SHA-256` digest before the artifact is trusted or executed. |

---

## 5. Ecosystem Implementation Matrix & Architectural Unification

### 5.1 Architectural Decision: Unification in `keepasswm-core`

To eliminate divergent cryptographic logic, policy drift, and duplicated C++ / C# / Rust security review surfaces, KeePassWM adopts the following architectural boundary:

1. **Unified Release Verification (`keepasswm-core`):** TUF v1.0.37 metadata parsing, canonical JSON verification, mandatory dual-family PQ signature verification (`ML-DSA-87` + `SLH-DSA-SHAKE-256s`), root-chaining, rollback/expiry checks, and channel enforcement are implemented **once** in pure, deterministic Rust inside `keepasswm-core` (caller passes UTC wall-clock time; `#![forbid(unsafe_code)]`; zero network or disk I/O), exposed to Desktop and Android through the fixed C ABI (`kpwm_core_call`) and linked directly by `keepasswm-server`.
2. **Unified SSH Policy & Phased Hybrid Sync Transport (`keepasswm-core` & `keepasswm-server`):** Shared SSH algorithm policy classification, host-key downgrade checks, and PQ SSH key primitives live in pure deterministic Rust inside `keepasswm-core` (strictly separated from I/O transport adapters so pure rule crates preserve their no-I/O determinism guarantee). SSH transport adoption follows a **Phased Hybrid** architecture:
   - **Host `sshd` default (`keepasswm-server`):** Production and internet-facing Sync Server deployments continue using hardened host OpenSSH `sshd` (`ForceCommand`) by default, relying on OS-maintained OpenSSH hardening and OpenSSH 10.6+/10.7+ PQ support.
   - **Phase 2a — Unified Rust SSH client (`keepasswm-core`):** Consolidate the PQ-capable SSH sync client transport in `keepasswm-core` (shared by Desktop and Android) rather than maintaining separate C++ (`libssh`/system `ssh`) and C#/Java SSH stacks.
   - **Phase 2b — Opt-in hardened built-in Rust SSH listener (`keepasswm-server`):** Provide an opt-in, hardened built-in Rust SSH listener inside `keepasswm-server` scoped for trusted **LAN / WireGuard** deployments, enforcing this policy's Recommended/Acceptable key and KEX tiers while keeping host `sshd` as the default for general and internet-exposed servers.

### 5.2 Repository Implementation Matrix

| Repository / Component | Current State (Policy v1 Baseline) | Target State (Policy v1) | Unification / Ownership |
| :--- | :--- | :--- | :--- |
| **`keepasswm-core`** | Pure Rust merge (`merge.plan`, `merge.plan_metadata`) and sync wire protocol (`kpwm-sync-v1`); SHA-256 digests (`kpwm-entry-digest-v1`, `VaultHash`); no release verifier or SSH policy module yet. | Hosts canonical **TUF dual-family PQ release verifier** (`ML-DSA-87` + `SLH-DSA-SHAKE-256s`), **SSH cryptographic policy & PQ key primitives**, and the **Phase 2a unified Rust SSH sync client transport** (separated cleanly from pure deterministic rule crates), with shared cross-platform vectors in `cases/`. | Single source of truth for release verification and SSH crypto policy across Desktop, Android, and Sync Server. |
| **`keepasswm-desktop`** | KDBX4 (`AES-256`/`ChaCha20`/`Twofish` + `Argon2id`/`Argon2d`); standalone **Ed25519** signed AppImage release manifest (Deprecated); SSH sync relies on external/platform SSH tooling; local browser IPC uses `NaCl box`; TLS via Qt/OpenSSL. | Consumes `keepasswm-core` TUF dual-family PQ verifier (dual-sign transition -> cutover -> retire Ed25519 before 31 Dec 2027); consumes unified PQ SSH transport/key policy (`ssh-mldsa87-p384`, `mlkem768x25519-sha256` default, UI warnings for Deprecated/Unrecommended keys/KEX); TLS 1.3 hybrid PQ; RFC 9980 OpenPGP v6 release signatures + transparency log. | Links `keepasswm-core` staticlib via C ABI. |
| **`keepasswm-android`** | KDBX4 (`AES-256`/`ChaCha20`/`Twofish` + `Argon2id`); APK signed with RSA/ECDSA + unsigned SHA-256 release checksums (Deprecated); `ModernAppUpdater` enforces exact signing-cert match; SSH/SFTP sync uses managed/Java SSH stack. | Consumes `keepasswm-core` TUF dual-family PQ verifier in `ModernAppUpdater` prior to APK install; updates cert check to support Android signing-key rotation lineage (ready for Android 17 `v3.2` hybrid `ML-DSA-65/87`); consumes unified PQ SSH transport/key policy with UI warnings for legacy keys/KEX; TLS 1.3 hybrid PQ. | Links `keepasswm-core` shared/native lib via C ABI (P/Invoke). |
| **`keepasswm-extension`** | Browser IPC via `NaCl box` (`tweetnacl`); Chromium CRX3 (RSA-2048/P-256) and Firefox AMO/XPI outer signatures; unsigned release SHA-256 checksums; WebAuthn passkey support. | Preserves CRX3 & AMO outer wrappers under Section 4.4 exceptions; publishes external **TUF dual-family PQ manifest** + RFC 9980 OpenPGP v6 signatures + transparency attestations covering `.crx`, `.xpi`, `updates.xml`, and source archives; WebAuthn prefers `ES384`/`ES512`/`RSA >= 3072-bit` when RP allows; local `NaCl box` IPC scheduled for future cryptographic review. | Release pipeline uses shared TUF signing tooling; browser runtime stays pure TypeScript/Web Crypto/`tweetnacl`. |
| **Sync Server (`keepasswm-server` / `keepasswm-syncd`)** | Zero-knowledge `kpwm-sync-v1` over OpenSSH `ForceCommand`; host/device keys and KEX depend on host `sshd` config; updater relies on HTTPS + SHA-256 checksums (Deprecated). | **Phased Hybrid SSH transport:** hardened host OpenSSH 10.6+/10.7+ `sshd` (`ForceCommand`) remains the default for production/internet-facing servers (preferring `ssh-mldsa87-p384` host/device keys and `mlkem768x25519-sha256` / `mlkem1024nistp384-sha384` KEX, rejecting finite-field DH and SHA-1), alongside a **Phase 2b opt-in hardened built-in Rust SSH listener** for trusted LAN/WireGuard deployments; `keepasswm-server-update` links `keepasswm-core` TUF dual-family PQ verifier directly in Rust before atomic binary replacement. | Direct Rust dependency on `keepasswm-core` verifier & policy crates. |

---

## 6. Policy Governance & Review Cadence

- **Versioning:** Any normative weakening or tier reclassification requires an explicit `POLICY_VERSION` increment, maintainer approval, and full cross-agent security audit.
- **Scheduled reviews:** Re-evaluate this policy at minimum **annually**, upon any NIST FIPS publication affecting post-quantum signatures/KEMs (such as FIPS 206 `FN-DSA`), upon OpenSSH PQ stabilization updates, or immediately upon any cryptanalytic break affecting an approved algorithm family.
- **Milestone checkpoints:**
  - **Before 31 December 2027:** Complete TUF dual-family PQ rollout across all repositories, retire standalone Ed25519 release manifests, and ensure all KeePassWM-managed SSH keys/KEX default to Recommended PQ algorithms with Deprecated warnings active on `<384-bit` ECC.
  - **Before 31 December 2028:** Complete transition away from transitional RSA/P-384/P-521 SSH keys and complete the scheduled cryptographic review of Browser-to-Desktop local IPC (`NaCl box`).

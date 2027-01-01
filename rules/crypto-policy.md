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
4. **Built-in and proven libraries first:** KeePassWM MUST NEVER hand-write cryptographic primitives, key parsers, signature encodings, or custom cryptographic protocols. Every repository MUST use the standard library, platform crypto APIs, or independently audited, actively maintained, license-compatible cryptographic libraries (for example: Botan, OpenSSL, OpenSSH, and Sequoia PGP).
   - **Time-bounded governance exception for Rust FIPS 204 / FIPS 205 crates (`ml-dsa`, `slh-dsa`):** As of Policy v1, RustCrypto's FIPS 204 (`ml-dsa`) and FIPS 205 (`slh-dsa`) crates have **not** yet undergone an independent third-party security audit. Their use inside `keepasswm-core` is permitted strictly under this explicit, time-bounded exception (re-evaluated at each annual Section 6 review and no later than **31 December 2027**) subject to all of the following mandatory compensating controls: (a) enforced `cargo deny` advisory/license/ban checks and a committed `Cargo.lock`; (b) deterministic CI verification against official **NIST ACVP / KAT** test vectors for `ML-DSA-87` and `SLH-DSA-SHAKE-256s`; (c) cross-implementation verification of TAP 21 and SLH-DSA vectors against at least one independent implementation (such as OpenSSL 3.5+/4.0, Botan 3, or `go-tuf` / `securesystemslib` TAP 21 fixtures); (d) mandatory dual-family multi-signature (`ML-DSA-87` + `SLH-DSA-SHAKE-256s`) so a flaw in a single crate or mathematical family cannot forge a release; and (e) migration to independently audited, GPL-3.0-compatible FIPS 204/205 implementations as they mature.
5. **Cryptographic agility:** Protocols, key metadata, and verification logic MUST identify algorithms explicitly by standardized scheme identifiers so algorithms can be added, deprecated, or retired cleanly without wire-format redesign.

---

## 2. Normative Transition Timelines (NIST 30 December 2026 Baseline)

KeePassWM anchors its ecosystem deprecation and removal schedule to **NIST's 30 December 2026 cryptographic transition timelines** (which supersede NIST SP 800-131A Rev. 3 and NIST IR 8547):

| Algorithm Class | Examples | NIST Status (as of 30 Dec 2026) | NIST Disallowed After | KeePassWM Enforcement Posture |
| :--- | :--- | :--- | :--- | :--- |
| **ECC <384-bit** | `Ed25519`, `Curve25519` / `X25519` (standalone network KEX), NIST `P-256` (`secp256r1`) | **Deprecated now** | **31 December 2027** (signing & new key establishment) | **Deprecated** immediately across SSH, standalone release signing, and network KEX (subject to the **Scoped External-Server TLS Exception** in [Section 4.7](#47-transport-tls--cryptographic-hashing) for third-party HTTPS servers not controlled by KeePassWM). Warn in UI; block silent downgrade; complete release-signing migration well before 31 Dec 2027. |
| **Other quantum-vulnerable public-key algorithms** | `RSA >= 2048-bit`, `ECC >= 384-bit` (`P-384`, `P-521`) | Acceptable until 31 Dec 2028; **Deprecated after 31 December 2028** | **31 December 2032** | `RSA >= 3072-bit` (`rsa-sha2-512` preferred; `rsa-sha2-256` transitional) and `P-384`/`P-521` signatures are **Acceptable** strictly as transitional fallbacks when a peer lacks PQ support (with all `RSA 2048–3071-bit` SSH keys already **Deprecated** regardless of SHA-2 hash); classical `P-384`/`P-521` KEX is **Unrecommended** across SSH and third-party TLS (Section 4.7). Target full PQ migration before 31 Dec 2028. |
| **Post-quantum & hybrid public-key algorithms** | `ML-DSA` (FIPS 204), `SLH-DSA` (FIPS 205), `ML-KEM` (FIPS 203) hybrid KEX, OpenSSH hybrid PQ keys, RFC 9980 OpenPGP v6 | **Approved / Recommended** | N/A | **Recommended** default for all new keys, handshakes, and release signing. |
| **256-bit symmetric ciphers, MACs, hashes & memory-hard KDFs** | `AES-256`, `ChaCha20`, `Twofish-256`, `SHA-256` / `SHA-384` / `SHA-512` / `SHA3-256`, `HMAC-SHA256`, `Argon2id` | **Acceptable through 2033+** | N/A (2033+) | **Recommended** (or **Acceptable** for `Argon2d`). Maintains >= 128-bit post-quantum security margin under Grover's algorithm. |
| **Broken / weak legacy primitives** | `DSA` (`ssh-dss`), `SHA-1` (`ssh-rsa`, `HMAC-SHA1`, TLS SHA-1), `MD5`, `RSA < 2048-bit`, finite-field DH, TLS < 1.2 | **Disallowed** | Already disallowed | **Unsupported** — hard-rejected everywhere (except the narrowly scoped external `zsync` delta exception in Section 4.7). |

> **Default-deny posture:** Any cryptographic algorithm, curve, cipher, MAC, or KEX mechanism not explicitly listed in the policy tables of Section 4 is **Unsupported** (fail closed; see [Section 3](#3-five-tier-policy-classification--enforcement-rules)).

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

**Default-Deny Rule (Fail Closed):** Any cryptographic algorithm, curve, cipher, MAC, KEX mechanism, hash, KDF, or signature scheme **not explicitly listed** in the Section 4 policy tables is **Unsupported** by default and MUST be hard-rejected (fail closed). Unlisted mechanisms MUST NEVER be accepted implicitly; adopting a new algorithm requires an explicit policy update assigning it to a tier.

---

## 4. Domain-Specific Cryptographic Standards

### 4.1 SSH Host & User Keys

Applies to SSH sync connections (both `kpwm-sync-v1` over SSH and plain SFTP), client key generation, host-key pinning, and Sync Server SSH transport (host `sshd` default and future opt-in built-in Rust SSH listener in `keepasswm-server`).

| Tier | Algorithms | Enforcement & Guidance |
| :--- | :--- | :--- |
| **Recommended** | `ssh-mldsa87-p384` *(preferred default for all new keys)*, `ssh-mldsa44-ed25519` | Requires OpenSSH 10.6+ / 10.7+ hybrid PQ key support. `ssh-mldsa87-p384` is the default for new KeePassWM device keys and server host keys; `ssh-mldsa44-ed25519` is also Recommended where compact keys or peer constraints apply. |
| **Acceptable** | `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`, `rsa-sha2-512` (`>= 3072-bit`), `rsa-sha2-256` (`>= 3072-bit`, *transitional*) | Transitional algorithms permitted when the remote SSH server does not yet support OpenSSH 10.6+/10.7+ hybrid PQ keys. Because RFC 8332 decouples the RSA signature hash from modulus size, both `rsa-sha2-512` and `rsa-sha2-256` with `>= 3072-bit` moduli are **Acceptable (Transitional)**, with `rsa-sha2-512` (`>= 3072-bit`) preferred. |
| **Deprecated** | `ssh-ed25519`, `ecdsa-sha2-nistp256`, `rsa-sha2-512` (`2048–3071-bit`), `rsa-sha2-256` (`2048–3071-bit`) | **Warn prominently in UI** (deprecated under NIST 30 Dec 2026 guidance; disallowed after 31 Dec 2027 for `<384-bit` ECC; all `2048–3071-bit` RSA SSH keys are **Deprecated** regardless of RFC 8332 SHA-2 hash, matching Section 2). **Block silent downgrade** from a pinned higher-tier key. Do not offer as default for newly generated keys. |
| **Unsupported** | `ssh-dss` (DSA), `ssh-rsa` (SHA-1 signatures), RSA `< 2048-bit`, SK/cert wrappers over banned base algorithms | **Hard-reject** on both host-key verification and user-key import/authentication. |

**Key-Attribute, Wrapper & Host-Key Pinning Rules:**
- **RFC 8332 RSA evaluation:** Policy evaluation MUST inspect both the negotiated RFC 8332 signature algorithm and the actual RSA modulus size (`< 2048-bit` or `ssh-rsa` SHA-1 -> **Unsupported**; `2048–3071-bit` with `rsa-sha2-256` or `rsa-sha2-512` -> **Deprecated**; `>= 3072-bit` with `rsa-sha2-256` or `rsa-sha2-512` -> **Acceptable (Transitional)**, preferring `rsa-sha2-512`).
- **FIDO2/SK (`sk-*`) and OpenSSH Certificate (`*-cert-v01@openssh.com`) wrappers:** Non-banned FIDO2/security-key (`sk-*`) and OpenSSH certificate (`*-cert-v01@openssh.com`) wrappers inherit the policy tier of their underlying signature algorithm(s). For OpenSSH certificates, **both** the subject/user key algorithm **and** the CA signing algorithm MUST be evaluated, and the certificate's effective policy tier is the **lower (weaker)** of the two (hard-rejecting immediately if either is **Unsupported**).
- **Host-key pinning & strict change-abort protection:** Clients pin the server host key fingerprint **and** key algorithm type on first trusted connection (TOFU or explicit out-of-band fingerprint entry).
  - **ANY unconfirmed host-key change MUST abort:** If a previously pinned host presents **any** different host key—whether a changed fingerprint of the same algorithm, a downgrade to a weaker policy tier, **or an apparent "upgrade" from a classical key to a PQ key** (for example, `ssh-ed25519` changing to `ssh-mldsa87-p384`)—the client MUST treat this as a host-key mismatch and **abort the connection immediately** without transmitting credentials or vault data until the user explicitly verifies the new fingerprint out of band and confirms the replacement. Clients MUST NEVER auto-accept a host-key change on the basis of a higher policy tier.
  - If the user inspects a changed host key that is also a tier regression (e.g., pinned `ssh-mldsa87-p384` replaced by `ssh-ed25519`), the confirmation flow MUST additionally display a prominent downgrade warning (and hard-reject any **Unsupported** key with no bypass toggle).
- Clients MUST honor `server-sig-algs` strictly within the allowed policy set and MUST NEVER fall back silently to `ssh-rsa` (SHA-1) or a weaker key type.

### 4.2 SSH Key Exchange (KEX), Ciphers, MACs & Strict-KEX

Applies to all SSH sync and SFTP transports across Desktop, Android, Core, and Sync Server.

#### SSH Key Exchange (KEX)

| Tier | Algorithms | Enforcement & Guidance |
| :--- | :--- | :--- |
| **Recommended** | `mlkem768x25519-sha256`, `mlkem1024nistp384-sha384` | Standardized FIPS 203 hybrid post-quantum KEX; listed first in client and server KEX proposal order. |
| **Acceptable** | `sntrup761x25519-sha512` *(and `sntrup761x25519-sha512@openssh.com`)* | Transitional hybrid post-quantum KEX permitted when talking to OpenSSH servers prior to ML-KEM support. |
| **Unrecommended** | `ecdh-sha2-nistp384`, `ecdh-sha2-nistp521` | Classical-only ECDH lacks HNDL protection. Permitted only when the remote server offers no PQ KEX; **MUST warn in UI** and MUST NEVER be preferred over any available PQ KEX. |
| **Deprecated** | `curve25519-sha256` *(and `curve25519-sha256@libssh.org`)*, `ecdh-sha2-nistp256` | Classical `<384-bit` ECC KEX (disallowed by NIST for new key establishment after 31 Dec 2027). **Warn prominently in UI**, block silent downgrade when PQ KEX was previously negotiated for the host, and remove prior to 31 Dec 2027. |
| **Unsupported** | Finite-field Diffie-Hellman (`diffie-hellman-group1-sha1`, `diffie-hellman-group14-sha1`, `diffie-hellman-group14-sha256`, `diffie-hellman-group16-sha512`, `diffie-hellman-group18-sha512`, `diffie-hellman-group-exchange-*`) | **Hard-reject**; omit from KEX proposals and fail closed if the server only offers finite-field DH. |

#### SSH Transport Ciphers, MACs & Handshake Hardening

| Tier | Ciphers, MACs & Handshake Extensions | Enforcement & Guidance |
| :--- | :--- | :--- |
| **Recommended** | **AEAD Ciphers (integrated MAC):** `chacha20-poly1305@openssh.com` *(requires Strict KEX; see below)*, `aes256-gcm@openssh.com`<br>**Strict KEX:** `kex-strict-c-v00@openssh.com` / `kex-strict-s-v00@openssh.com`<br>**Compression:** `none` | Default proposal order for all KeePassWM SSH clients and Sync Server configs. AEAD ciphers provide authenticated encryption with >= 128-bit post-quantum security margin; Strict KEX defends against prefix-truncation (Terrapin / CVE-2023-48795) attacks and MUST be proposed and enforced whenever the peer supports it. |
| **Acceptable** | **CTR + Encrypt-then-MAC (EtM):** `aes256-ctr` paired strictly with `hmac-sha2-512-etm@openssh.com` or `hmac-sha2-256-etm@openssh.com` *(requires Strict KEX; see below)*<br>**Compression:** `zlib@openssh.com` *(post-auth only, if explicitly configured)* | Permitted strictly as a fallback when a remote peer lacks AEAD ciphers **and** supports Strict KEX. Never preferred over AEAD ciphers. |
| **Unrecommended** | `aes128-gcm@openssh.com`, `aes192-ctr` or `aes128-ctr` paired with `hmac-sha2-512-etm@openssh.com`, `hmac-sha2-256-etm@openssh.com`, or `umac-128-etm@openssh.com` *(and `aes256-ctr` paired with `umac-128-etm@openssh.com`; all `*-etm@openssh.com` modes require Strict KEX)* | Symmetric keys `< 256-bit` (`aes192-ctr`, `aes128-gcm@openssh.com`, `aes128-ctr`) and 128-bit `umac-128-etm@openssh.com` have reduced Grover post-quantum security margin compared to 256-bit ciphers and SHA-2 EtM MACs. MUST NOT be preferred over 256-bit ciphers or `hmac-sha2-{512,256}-etm@openssh.com`; surface a warning if negotiated. |
| **Unsupported** | All CBC ciphers (`*-cbc`), RC4 (`arcfour*`), 3DES (`3des-*`), Blowfish, `none` cipher/MAC; all SHA-1, MD5, `umac-64*`, and non-EtM MACs (`hmac-sha2-256`, `hmac-sha2-512`, `umac-128@openssh.com` without `-etm@openssh.com`); pre-auth compression (`zlib`); any unlisted cipher, MAC, or compression algorithm (Section 3 default-deny) | **Hard-reject**; omit from client and server proposals and fail closed if the peer offers only banned or unlisted ciphers or MACs. |

**Strict KEX & Terrapin (CVE-2023-48795) Mitigation Rule:**
- Clients and servers MUST always advertise OpenSSH Strict KEX (`kex-strict-c-v00@openssh.com` / `kex-strict-s-v00@openssh.com`) and enforce Strict KEX handshake semantics whenever supported by the peer.
- **When a peer lacks Strict KEX:** Because `chacha20-poly1305@openssh.com` and all Encrypt-then-MAC (`*-etm@openssh.com`) transport modes are vulnerable to prefix-truncation (Terrapin, CVE-2023-48795) without Strict KEX, clients **MUST** require `aes256-gcm@openssh.com` (immune to Terrapin) or **abort fail-closed** with an actionable error advising the user to upgrade the SSH server to a Strict-KEX-capable OpenSSH release (`>= 9.6`). Clients MUST NEVER silently negotiate `chacha20-poly1305@openssh.com` or any `*-etm@openssh.com` mode without Strict KEX.

### 4.3 Application & Release Signing

Full normative specification is defined in [`rules/release-signing.md`](release-signing.md).

| Tier | Mechanism | Enforcement & Guidance |
| :--- | :--- | :--- |
| **Recommended** | **TUF v1.0.37 + TAP 21 v1 (`ml-dsa-87/1`) + KeePassWM TAP 9 SLH-DSA extension (`kpwm-slh-dsa-shake-256s/1`)** with **mandatory dual-family PQ multi-signature** (`ML-DSA-87` [FIPS 204] **AND** `SLH-DSA-SHAKE-256s` [FIPS 205]) + Offline Root + short-lived Timestamp/Snapshot (isolated in dedicated refresh environments) + **RFC 9980 OpenPGP v6** (`ML-DSA-87+Ed448`, `ML-DSA-65+Ed25519`, `SLH-DSA-SHAKE-256s`) detached/tag signatures + append-only transparency log (Sigstore Rekor / GitHub immutable attestations) and/or RFC 3161 trusted timestamps | Target standard across all five KeePassWM repositories. Requires **both** independent PQ families (lattice + hash-based) to verify; never "any 1 of 2" and never two keys from the same family. |
| **Deprecated** | Standalone `Ed25519` release manifests *(current Desktop updater)*; HTTPS + unsigned `SHA-256` checksums only *(current Android, Sync Server, and Extension release artifacts)* | **Active migration targets.** Retained strictly during the transitional rollout defined in [`rules/release-signing.md`](release-signing.md#8-zero-breakage-transitional-rollout-plan) and retired ahead of the 31 Dec 2027 NIST disallowance deadline. |
| **Unsupported** | Unsigned binaries without out-of-band integrity, `SHA-1`/`MD5` release digests, single-family online-only signing without Offline Root separation | **Hard-reject.** |

### 4.4 Platform-Imposed Classical Wrappers (Explicit Policy Exceptions)

Certain operating systems, browsers, and web authentication standards mandate classical outer signatures or algorithm negotiations outside KeePassWM's control. Each exception below is **strictly scoped to the platform-imposed boundary** and carries a binding compensating control and documented residual risk:

| Platform Boundary | Imposed Classical Constraint | Policy Classification | Mandatory Compensating Control, Residual Risk & Evolution Path |
| :--- | :--- | :--- | :--- |
| **Android `<= 16` `PackageManager`** | Enforces RSA / ECDSA outer APK signatures (APK Signature Scheme v2 / v3 / v3.1). | **Scoped Platform Exception** | 1. Layer independent **TUF dual-family PQ (`ML-DSA-87` + `SLH-DSA-SHAKE-256s`) verification** inside `ModernAppUpdater` before invoking Android package installation.<br>2. Update the in-app updater's exact-signing-certificate check to support Android signing-key **rotation lineage** (`SigningInfo.getSigningCertificateHistory()` / proof-of-rotation) so migrating to **Android 17 APK Signature Scheme v3.2** (hybrid `ML-DSA-65` / `ML-DSA-87`) preserves seamless self-updates. |
| **Chromium CRX3 Packaging** | CRX3 format hardcodes RSA-2048 or ECDSA P-256 outer signatures; the Chromium extension ID is cryptographically derived from the CRX public key (rotating the CRX key changes the extension ID and breaks Desktop native-messaging allowlisting). | **Scoped Platform Exception** | Keep the stable CRX3 key exclusively for Chromium outer packaging and extension ID continuity; publish an **external TUF dual-family PQ manifest** + RFC 9980 OpenPGP v6 signatures covering `.crx`, `updates.xml`, and source archives.<br>**Explicit residual risk:** `keepasswm-extension` does **not** embed a TUF verifier, and Chromium automatic extension updates verify only the classical CRX3 outer signature. The external TUF manifest and OpenPGP v6 signatures therefore protect **independent manual, auditor, and CI verification only** and do not gate automatic browser updates until Chromium adds PQ extension signing. |
| **Firefox AMO / XPI Packaging** | Mozilla signs distributed `.xpi` packages using Mozilla's PKCS#7 / COSE signing infrastructure. | **Scoped Platform Exception** | Publish an **external TUF dual-family PQ manifest** + RFC 9980 OpenPGP v6 signatures covering `.xpi` artifacts and source archives.<br>**Explicit residual risk:** `keepasswm-extension` does **not** embed a TUF verifier, and Firefox automatic extension updates verify only Mozilla's classical PKCS#7 / COSE signature. The external TUF manifest and OpenPGP v6 signatures therefore protect **independent manual, auditor, and CI verification only** and do not gate automatic browser updates until Mozilla adds PQ add-on signing. |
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
| **Recommended** | **TLS 1.3** with hybrid post-quantum key exchange (`X25519MLKEM768`, `SecP384r1MLKEM1024`) and AEAD ciphers (`TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256`) | Default proposal order for all outbound HTTPS traffic whenever supported by the platform TLS stack and remote endpoint. |
| **Acceptable** | **TLS 1.3** with hybrid post-quantum key exchange (`SecP256r1MLKEM768`) and AEAD ciphers (`TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256`) | Permitted hybrid post-quantum fallback providing full `ML-KEM-768` HNDL protection when a remote server offers `SecP256r1MLKEM768` instead of `X25519MLKEM768` or `SecP384r1MLKEM1024`. `X25519MLKEM768` and `SecP384r1MLKEM1024` are preferred. |
| **Unrecommended** *(Scoped External-Server TLS Exception)* | **TLS 1.3** with classical `>= 384-bit` ECC key exchange (`P-384` / `secp384r1`, `P-521` / `secp521r1`) + AEAD ciphers (`TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256`); **TLS 1.2** with forward-secret ECDHE over `>= 384-bit` curves (`P-384`, `P-521`) + AEAD ciphers (`ECDHE-*-AES256-GCM-SHA384`, `ECDHE-*-CHACHA20-POLY1305`, `ECDHE-*-AES128-GCM-SHA256`) | Consistent with [Section 2](#2-normative-transition-timelines-nist-30-december-2026-baseline) (classical `P-384`/`P-521` KEX lacks HNDL protection; NIST acceptable until 31 Dec 2028, deprecated after 31 Dec 2028). Permitted for third-party HTTPS servers that do not yet offer hybrid PQ KEX; clients MUST prefer TLS 1.3 over TLS 1.2 and propose hybrid PQ groups first. Never silently downgrade a pinned or previously hybrid-PQ-capable sync endpoint. |
| **Deprecated** *(Scoped External-Server TLS Exception)* | **TLS 1.3** with classical `< 384-bit` ECC key exchange (`X25519`, `P-256` / `secp256r1`) + AEAD ciphers (`TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256`); **TLS 1.2** with forward-secret ECDHE over `< 384-bit` curves (`X25519`, `P-256`) + AEAD ciphers (`ECDHE-*-AES256-GCM-SHA384`, `ECDHE-*-CHACHA20-POLY1305`, `ECDHE-*-AES128-GCM-SHA256`) | Consistent with [Section 2](#2-normative-transition-timelines-nist-30-december-2026-baseline) (`< 384-bit` ECC network KEX is **Deprecated** now and NIST-disallowed after 31 Dec 2027). Permitted strictly under the Scoped External-Server TLS Exception below when a third-party HTTPS server offers no hybrid PQ or `>= 384-bit` group. |
| **Unsupported** | TLS 1.0, TLS 1.1, SSLv3; static RSA key exchange; finite-field DHE (`DHE-*`); curves `< 256-bit` or non-standard curves; RC4, 3DES, CBC-mode or SHA-1 ciphersuites; NULL/anonymous/export ciphers; disabled certificate or hostname verification; any unlisted protocol, KEX group, or ciphersuite (Section 3 default-deny) | **Hard-reject.** Certificate validation MUST NEVER be disabled for update checks, downloads, or sync. |

**Scoped External-Server / GitHub-CDN TLS Exception & Post–31 December 2027 Expectations:**
- **Scope & rationale:** Unlike KeePassWM-controlled SSH sync (where KeePassWM controls both client and companion Sync Server), outbound HTTPS connects to third-party servers (GitHub API / release CDNs, website favicon hosts, and user-configured WebDAV/cloud providers) whose supported TLS groups are outside KeePassWM's control. Critical payloads over HTTPS remain independently protected end-to-end: release updates are verified via **TUF dual-family PQ signatures** (`rules/release-signing.md`) and synced vaults are encrypted end-to-end with **KDBX4 (`AES-256`/`ChaCha20` + `Argon2id`)**.
- **Client enforcement:** Clients MUST advertise hybrid PQ groups (`X25519MLKEM768`, `SecP384r1MLKEM1024`, optionally followed by `SecP256r1MLKEM768`) first, followed by `P-384`/`P-521`, before `X25519`/`P-256`, and MUST prefer TLS 1.3 over TLS 1.2. For **user-configured HTTPS sync endpoints** (such as self-hosted WebDAV/cloud), clients MUST surface a clear settings/connection warning when **Unrecommended** or **Deprecated** classical KEX is negotiated and MUST block silent downgrade if hybrid PQ KEX was previously negotiated for that endpoint. For **public TUF-verified update/CDN fetches** and **non-sensitive favicon fetches**, clients MAY negotiate classical `P-384`/`P-521` or `X25519`/`P-256` without blocking when the third-party server offers no higher-tier group.
- **Post–31 December 2027 posture:** After **31 December 2027** (NIST disallowance of `< 384-bit` ECC key establishment), KeePassWM will re-evaluate external-server hybrid-PQ adoption at the annual Section 6 review: user-configured HTTPS sync servers restricted to `X25519`/`P-256` will require an explicit opt-in legacy-compatibility override with prominent warning, and `X25519`/`P-256` will be removed from default proposals for KeePassWM-targeted GitHub/CDN update fetches once GitHub/CDN endpoints universally serve `X25519MLKEM768` or `P-384`. Certificate/hostname validation and TUF/KDBX4 end-to-end protections are NEVER relaxed.

#### Cryptographic Hashing

| Tier | Algorithms | Enforcement & Guidance |
| :--- | :--- | :--- |
| **Recommended** | `SHA-256`, `SHA-384`, `SHA-512`, `SHA3-256` *(and `SHAKE256` internally within FIPS 204/205)* | Required for all integrity digests, TUF metadata/artifact hashes, `kpwm-entry-digest-v1`, `VaultHash`, and commitment hashes. |
| **Unsupported** | `SHA-1`, `MD5`, `MD4` | **Banned** everywhere.<br>**Single narrowly scoped exception:** External `zsync` delta block checksums mandated by the upstream `.zsync` file format may be used solely as a transport-optimization hint to locate unchanged blocks, **provided** final assembled file integrity is strictly superseded and verified against a cryptographically signed `SHA-256` digest before the artifact is trusted or executed. |

---

## 5. Ecosystem Implementation Matrix & Architectural Unification

### 5.1 Architectural Decision: Unification in `keepasswm-core`

To eliminate divergent cryptographic logic, policy drift, and duplicated C++ / C# / Rust security review surfaces, KeePassWM adopts the following architectural boundary:

1. **Unified Release Verification (`keepasswm-core`):** TUF v1.0.37 + TAP 21 v1 + KeePassWM TAP 9 extension metadata parsing, canonical JSON verification, mandatory dual-family PQ signature verification (`ml-dsa-87/1` + `kpwm-slh-dsa-shake-256s/1`), root-chaining, rollback/expiry checks, and channel enforcement are implemented **once** in pure, deterministic Rust inside `keepasswm-core` (caller passes UTC wall-clock time; `#![forbid(unsafe_code)]`; zero network or disk I/O), exposed to Desktop and Android through the fixed C ABI (`kpwm_core_call`) and—subject to the `AGENTS.md` prerequisite below—linked directly as a pure Rust crate by `keepasswm-server`.
2. **Unified SSH Policy & Phased Hybrid Sync Transport (`keepasswm-core` & `keepasswm-server`):** Shared SSH algorithm policy classification, host-key downgrade checks, and PQ SSH key parsing/validation primitives live in pure deterministic, 100% I/O-free Rust inside `keepasswm-core`. SSH transport adoption follows a **Phased Hybrid** architecture:
   - **Host `sshd` default (`keepasswm-server`):** Production and internet-facing Sync Server deployments continue using hardened host OpenSSH `sshd` (`ForceCommand`) by default, relying on OS-maintained OpenSSH hardening and OpenSSH 10.6+/10.7+ PQ support.
   - **Phase 2a — Unified Rust SSH client (`keepasswm-core`):** Consolidate the PQ-capable SSH sync client transport in a dedicated transport adapter crate (shared by Desktop and Android) rather than maintaining separate C++ (`libssh`/system `ssh`) and C#/Java SSH stacks, kept strictly isolated from pure deterministic rule crates.
   - **Phase 2b — Opt-in hardened built-in Rust SSH listener (`keepasswm-server`):** Provide an opt-in, hardened built-in Rust SSH listener inside `keepasswm-server` scoped for trusted **LAN / WireGuard** deployments, enforcing this policy's Recommended/Acceptable key, KEX, cipher, MAC, and Strict-KEX tiers while keeping host `sshd` as the default for general and internet-exposed servers.

**Mandatory `keepasswm-core/AGENTS.md` Governance Prerequisite:** Current `keepasswm-core/AGENTS.md` architecture rules restrict all `keepasswm-core` module crates to pure, deterministic, I/O-free logic and designate `crates/ffi/` as the only crate linked by downstream applications. Therefore, **before** implementing either (a) direct Rust crate linking from `keepasswm-server` into `keepasswm-core`'s pure `release_verify` / SSH-policy crates, or (b) any Phase 2a SSH network-transport crate inside `keepasswm-core`, an explicit **maintainer-approved update to `keepasswm-core/AGENTS.md`** MUST land first—explicitly authorizing those boundaries while preserving the strict 100% I/O-free, `#![forbid(unsafe_code)]`, deterministic invariant for all pure rule, crypto, TUF, and SSH-key/policy crates.

### 5.2 Repository Implementation Matrix

| Repository / Component | Current State (Policy v1 Baseline) | Target State (Policy v1) | Unification / Ownership |
| :--- | :--- | :--- | :--- |
| **`keepasswm-core`** | Pure Rust merge (`merge.plan`, `merge.plan_metadata`) and sync wire protocol (`kpwm-sync-v1`); SHA-256 digests (`kpwm-entry-digest-v1`, `VaultHash`); no release verifier or SSH policy module yet. | Hosts canonical pure I/O-free **TUF dual-family PQ release verifier** (`ml-dsa-87/1` + `kpwm-slh-dsa-shake-256s/1`) and **SSH cryptographic policy & PQ key primitives**, plus (pending maintainer-approved `AGENTS.md` update) the **Phase 2a unified Rust SSH sync client transport** strictly separated from pure deterministic rule crates, with shared cross-platform vectors in `cases/`. | Single source of truth for release verification and SSH crypto policy across Desktop, Android, and Sync Server. |
| **`keepasswm-desktop`** | KDBX4 (`AES-256`/`ChaCha20`/`Twofish` + `Argon2id`/`Argon2d`); standalone **Ed25519** signed AppImage release manifest (Deprecated); SSH sync relies on external/platform SSH tooling; local browser IPC uses `NaCl box`; TLS via Qt/OpenSSL. | Consumes `keepasswm-core` TUF dual-family PQ verifier (dual-sign transition -> cutover -> retire Ed25519 before 31 Dec 2027); consumes unified PQ SSH transport/key policy (`ssh-mldsa87-p384`, `mlkem768x25519-sha256` default, AEAD + Strict KEX, UI warnings for Deprecated/Unrecommended keys/KEX); TLS 1.3 hybrid PQ; RFC 9980 OpenPGP v6 release signatures + transparency log. | Links `keepasswm-core` staticlib via C ABI. |
| **`keepasswm-android`** | KDBX4 (`AES-256`/`ChaCha20`/`Twofish` + `Argon2id`); APK signed with RSA/ECDSA + unsigned SHA-256 release checksums (Deprecated); `ModernAppUpdater` enforces exact signing-cert match; SSH/SFTP sync uses managed/Java SSH stack. | Consumes `keepasswm-core` TUF dual-family PQ verifier in `ModernAppUpdater` prior to APK install; updates cert check to support Android signing-key rotation lineage (ready for Android 17 `v3.2` hybrid `ML-DSA-65/87`); consumes unified PQ SSH transport/key policy with UI warnings for legacy keys/KEX; TLS 1.3 hybrid PQ. | Links `keepasswm-core` shared/native lib via C ABI (P/Invoke). |
| **`keepasswm-extension`** | Browser IPC via `NaCl box` (`tweetnacl`); Chromium CRX3 (RSA-2048/P-256) and Firefox AMO/XPI outer signatures; unsigned release SHA-256 checksums; WebAuthn passkey support. | Preserves CRX3 & AMO outer wrappers under Section 4.4 exceptions (does **not** embed a TUF verifier; browser auto-update residual risk recorded in Section 4.4); publishes external **TUF dual-family PQ manifest** + RFC 9980 OpenPGP v6 signatures + transparency attestations for manual/auditor/CI verification; WebAuthn prefers `ES384`/`ES512`/`RSA >= 3072-bit` when RP allows; local `NaCl box` IPC scheduled for future cryptographic review. | Release pipeline uses shared TUF signing tooling; browser runtime stays pure TypeScript/Web Crypto/`tweetnacl`. |
| **Sync Server (`keepasswm-server` / `keepasswm-syncd`)** | Zero-knowledge `kpwm-sync-v1` over OpenSSH `ForceCommand`; host/device keys and KEX depend on host `sshd` config; updater relies on HTTPS + SHA-256 checksums (Deprecated). | **Phased Hybrid SSH transport:** hardened host OpenSSH 10.6+/10.7+ `sshd` (`ForceCommand`) remains the default for production/internet-facing servers (preferring `ssh-mldsa87-p384` host/device keys, `mlkem768x25519-sha256` / `mlkem1024nistp384-sha384` KEX, AEAD ciphers + Strict KEX, rejecting finite-field DH, CBC, and SHA-1), alongside a **Phase 2b opt-in hardened built-in Rust SSH listener** for trusted LAN/WireGuard deployments; `keepasswm-server-update` links `keepasswm-core`'s pure `release_verify` crate directly in Rust before atomic binary replacement *(pending maintainer-approved `keepasswm-core/AGENTS.md` update)*. | Direct Rust dependency on `keepasswm-core` pure verifier & policy crates (after `AGENTS.md` update). |

---

## 6. Policy Governance & Review Cadence

- **Versioning:** Any normative weakening or tier reclassification requires an explicit `POLICY_VERSION` increment, maintainer approval, and full cross-agent security audit.
- **Scheduled reviews:** Re-evaluate this policy at minimum **annually**, upon any NIST FIPS publication affecting post-quantum signatures/KEMs (such as FIPS 206 `FN-DSA`), upon OpenSSH PQ stabilization updates, or immediately upon any cryptanalytic break affecting an approved algorithm family.
- **Milestone checkpoints:**
  - **Before 31 December 2027:** Complete TUF dual-family PQ rollout across all repositories, retire standalone Ed25519 release manifests, ensure all KeePassWM-managed SSH keys/KEX default to Recommended PQ algorithms with Deprecated warnings active on `<384-bit` ECC, review the time-bounded Rust FIPS 204/205 crate audit exception (Section 1 item 4), and review external-server TLS `X25519`/`P-256` deprecation enforcement (Section 4.7).
  - **Before 31 December 2028:** Complete transition away from transitional RSA/P-384/P-521 SSH keys and complete the scheduled cryptographic review of Browser-to-Desktop local IPC (`NaCl box`).

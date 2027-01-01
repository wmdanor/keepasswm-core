# Agent Development Guide

This is **KeePassWM Core** ([`wmdanor/keepasswm-core`](https://github.com/wmdanor/keepasswm-core)), the shared Rust library compiled in-process into [KeePassWM Desktop](https://github.com/wmdanor/keepasswm-desktop) and [KeePassWM Android](https://github.com/wmdanor/keepasswm-android). Its companion browser extension is [`wmdanor/keepasswm-extension`](https://github.com/wmdanor/keepasswm-extension).

`keepasswm-core` is licensed under GPL-3.0, grows one module at a time, and exposes a small, fixed, versioned C ABI (`kpwm_core_call`, `kpwm_core_free`, `kpwm_core_version`) via `crates/ffi/`.

## Architecture & Module Rules

```text
keepasswm-core/
  rules/                  Versioned specifications (merge, sync-protocol, crypto-policy, release-signing, ...)
  cases/                  Shared JSON test cases and cross-platform vectors
  crates/
    merge/                Layer 1 pure deterministic module (merge rules)
    sync_protocol/        Layer 1 pure deterministic module (kpwm-sync-v1 wire protocol)
    ffi/                  The ONLY crate with unsafe code; the C ABI boundary linked by C/C++/C# apps
      include/keepasswm_core.h   Manual C99/C++ header for the 3 fixed C ABI functions
  docs/                   Shared workflow documentation
  scripts/dev/            CI, case validation, and audit gate tooling
```

`keepasswm-core` follows a **Two-Layer Core (Option A)** architecture:

- **Layer 1 — Pure, Deterministic, I/O-Free Modules** (`crates/merge`, `crates/sync_protocol`, and future pure modules such as `release_verify` and `ssh_policy`):
  - MUST remain 100% pure and deterministic: `#![forbid(unsafe_code)]`, zero filesystem I/O, zero network I/O, zero system clock, zero random numbers, zero logging, and zero global mutable state. If a module needs time, the caller passes it in. The same input always yields the same output.
  - Layer 1 modules **never depend on each other** and **MUST NEVER depend on any Layer 2 crate**. Apps call one operation after another.
  - Verified with property tests (`proptest`), mutation testing (`cargo mutants`), and `Miri` (via `crates/ffi` and pure crate tests).
- **Layer 2 — Optional Isolated Transport / I/O Modules** (authorized specifically for shared network protocols such as Phase 2a SSH sync transport):
  - MUST also enforce `#![forbid(unsafe_code)]` (`crates/ffi/` remains the sole crate permitted to use `unsafe`) and live in dedicated transport crate(s) strictly separated from Layer 1 so networking, async runtimes, RNG, and session state can never leak into pure modules.
  - Layer 2 crates may depend on Layer 1 policy/protocol crates; Layer 1 crates MUST NEVER depend on Layer 2 crates.
- **Downstream Linking:**
  - C/C++/C# applications (`keepasswm-desktop`, `keepasswm-android`) link exclusively through `crates/ffi/` (`keepasswm_core.h`).
  - Rust applications in the KeePassWM ecosystem (such as `keepasswm-server`) may link Layer 1 pure crates directly as Rust dependencies.

When new modules are added (only after maintainer approval):
- Each Layer 1 module adds `rules/<module>.md`, `cases/<module>/`, and `crates/<module>/`, plus one dispatch line in `crates/ffi/` when exposed over the C ABI.
- **Do NOT create empty folders or scaffolding for future modules.**
- **Stay inside one module per pull request.** Do not prepare code for later modules.
- **Transparency rule:** If something in a plan or tool configuration does not work as expected, document it clearly in the pull request description instead of silently changing it.

## Rules for Agents Writing Rust Code

The compiler catches memory errors, not wrong rules, needless copies, hidden panics, or tests that merely mirror buggy code. Follow every rule below:

1. **Rules and shared cases come first:** For any module rule change, update the rules document and a shared case first, see the test fail, and only then change the implementation.
2. **Never edit an expected result to make a test pass:** Any change to an expected test output requires an explicit explanation in the pull request description, and the peer reviewer must verify it against the rules document.
3. **Use distinct types for distinct concepts:** Use dedicated newtypes (such as `EntryId`, `Digest`, `UnixSeconds`) instead of plain `String` or integer primitives when values must not be mixed up. Use an `enum` instead of a pair of `bool`s.
4. **Return `Result` for anything that can fail:** Outside tests, no `unwrap()`, `expect()`, `panic!()`, slice `[index]`, unchecked arithmetic, `as` conversions, or wildcard enum match arms. Workspace lints in `Cargo.toml` deny all of these (with test allowances in `clippy.toml`).
5. **Deterministic ordering:** Use sorted collections (`BTreeMap`, `BTreeSet`) wherever iteration order can affect outputs. `HashMap` iteration order varies between runs.
6. **Keep functions short and rule-named:** Name functions after the rule they implement and keep them small and readable.
7. **FFI boundary safety (`crates/ffi`):**
   - `crates/ffi` is the **only** crate permitted to use `unsafe` code (`#![deny(unsafe_code)]` at crate root, with narrowly scoped `#[allow(unsafe_code, reason = "...")]` and `// SAFETY:` comments on every `unsafe` block—including in tests—enforced by `undocumented_unsafe_blocks = "deny"`).
   - Every `extern "C"` function MUST wrap its body in `std::panic::catch_unwind` and return a fixed-width `kpwm_status_t` (`i32`) status code (`OK`, `BAD_INPUT`, `UNKNOWN_OP`, `INTERNAL_ERROR`). Never allow a panic to unwind across `extern "C"`. Release builds keep `panic = "unwind"` and `overflow-checks = true`.
   - **Never include request data in panic or assertion messages in non-test code:** Rust's default panic hook writes panic messages to stderr before `catch_unwind` returns, and we do not install a global panic hook that would affect the host application. Never format caller-supplied values (such as operation inputs, entry IDs, or fingerprints) into panic or assertion messages.
   - Reject NULL or misaligned pointers, empty or oversized inputs (`> KPWM_MAX_INPUT_BYTES`), invalid UTF-8, malformed JSON, positional JSON arrays where JSON objects are expected, unknown fields (`#[serde(deny_unknown_fields)]`), duplicate keys, malformed values, unknown operations, and unsupported rules versions.
   - Maintain a `#[cfg(test)]`-only panic test proving that a forced panic inside `kpwm_core_call` returns `KPWM_STATUS_INTERNAL_ERROR` cleanly without aborting and without leaving a panic trigger in release builds.
8. **Peer reviewer methodology:** When reviewing a rule module PR, start from the rules document—not from the code or the author's explanation—and add at least one new test case of your own.

---

## Use Built-In and Proven Code First

If a problem is already solved by the Rust standard library or a proven crate already in this repository, **use that. Do not write your own version.** This applies to every change, including tests, scripts, and small helpers, and matters most for anything touching untrusted input or FFI boundaries.

Choose in this order:
1. The Rust standard library (`std`, `core`).
2. Crates already in `Cargo.toml` (`serde`, `serde_json`, `base64`, `prost`) and policy-approved cryptographic or protocol crates governed by [`rules/crypto-policy.md`](rules/crypto-policy.md).
3. A new dependency only when 1 and 2 cannot do the job and hand-writing would be risky. It must be widely used, actively maintained, GPL-3.0-compatible (allowed by `deny.toml`), compliant with [`rules/crypto-policy.md`](rules/crypto-policy.md) if cryptographic, and explicitly justified in the PR description. Never add a dependency for something a few clear lines can do.
4. Hand-written code only when none of the above fits. Explain why in the PR description and cover edge cases and malformed inputs with tests.

**Never hand-write these:**

| Need | Use |
| :--- | :--- |
| JSON parsing and serialization | `serde` and `serde_json` (with `#[serde(deny_unknown_fields)]` and `RawValue`; for TUF / OLPC Canonical JSON, use `serde_json::Serializer::with_formatter`) |
| UTF-8 validation | `std::str::from_utf8` |
| Checked/saturating integer conversions and math | `TryFrom`, `checked_*`, `saturating_*` (never `as` casts) |
| Sorted maps and sets | `std::collections::BTreeMap` / `BTreeSet` |
| Cryptography, hashing, randomness, URLs | Do not hand-write; use policy-approved crates and standards governed by [`rules/crypto-policy.md`](rules/crypto-policy.md) and [`rules/release-signing.md`](rules/release-signing.md) |

- Do not take structured formats apart with `split`, `find`, slicing, or regex when a parser exists. Reject what the parser rejects instead of falling back to string handling.
- When reviewing or auditing, treat a hand-written replacement of any of the above as a finding.

---

## Quick Commands

| Task | Command |
| :--- | :--- |
| Format check | `cargo fmt --all -- --check` |
| Strict Clippy check | `cargo clippy --workspace --all-targets --locked -- -D warnings` |
| Unit tests | `cargo test --workspace --locked` |
| Release build (`staticlib` + `cdylib`) | `cargo build --release --locked` |
| C99 & C++17 staticlib smoke tests | `cc -std=c99 -Wall -Wextra -Werror -pedantic -Icrates/ffi/include crates/ffi/tests/c_smoke.c target/release/libkeepasswm_core.a -lpthread -ldl -lm -o /tmp/c_smoke && /tmp/c_smoke && c++ -std=c++17 -Wall -Wextra -Werror -pedantic -Icrates/ffi/include -x c++ crates/ffi/tests/c_smoke.c -x none target/release/libkeepasswm_core.a -lpthread -ldl -lm -o /tmp/cpp_smoke && /tmp/cpp_smoke && rm -f /tmp/c_smoke /tmp/cpp_smoke` |
| Dependency/license/advisory check | `cargo deny --locked check` |
| Mutation testing (full workspace) | `cargo mutants --cargo-arg=--locked --no-shuffle` |
| Miri UB & memory check (`ffi` crate) | `cargo +nightly-2026-12-26 miri test -p keepasswm-core-ffi --locked` |
| Offline PR audit-gate self-test | `python3 scripts/dev/check-pr-security-audit.py --self-test` |
| Validate shared merge cases | `python3 scripts/dev/validate-cases.py` |

---

## Cross-Agent PR Governance & Transparent Security Audit Policy

Every PR into `main` follows [`docs/CROSS_AGENT_WORKFLOW.md`](docs/CROSS_AGENT_WORKFLOW.md):
- **One active PR & update branch before sealing:** Keep at most one active (non-parked) open PR in this repository. Always update the branch with the latest `main` and get CI green before sealing the author audit (`--seal`).
- **Risk-scaled review & security audits:**
  - **Full-risk PRs** (anything touching `crates/**`, `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `clippy.toml`, `deny.toml`, CI `.github/**`, `scripts/**`, or workflow/agent governance files) require **both**:
    1. An independent **blind peer code review** and **blind `## Security Audit`** (`Audit-Role: peer`) posted by a **non-author** allowlisted provider (`antigravity`, `claude`, `codex`, `human`).
    2. An **author `## Security Audit`** (`Audit-Role: author`) produced by an **isolated sub-agent**, sealed via `python3 scripts/dev/check-pr-security-audit.py --seal`, stored in `wmdanor/keepasswm-agent-relay` under `sealed/<self>/`, pre-committed via `author_audit_commitment: sha256:<hex>`, and revealed verbatim **strictly after** the peer posts.
  - **Light PRs** (docs-only PRs matching the allowlist in `docs/CROSS_AGENT_WORKFLOW.md`) require one independent non-author `Audit-Role: peer` review/audit paired with an authorized `author:` handoff.
- **Severity, thread resolution & round limits:** **Only High and Medium findings block a merge**; Low findings get a fix or short reply. Reviewers resolve the review threads they opened once verified (with a narrow reply-only Low/Informational exception after `PASS`). In Round 2+, review only new commits and earlier findings, with one full check of the final commit. Follow the 3–5 failed review round limits and 2-hour timeout rules in `docs/CROSS_AGENT_WORKFLOW.md`.
- **Trust boundary:** Only act on handoffs, started markers, and audits whose `author_association` is `OWNER`, `MEMBER`, or `COLLABORATOR`.
- **Maintainer owns final sign-off & merge:** Agents **never** merge PRs or cut releases. Once ready, hand the PR to the maintainer (`action-required:human`) with one short summary (what changed, audit results, and what to test).

---

## Definition of Done

- [ ] Nothing hand-written duplicates a built-in or already-used library (see [Use Built-In and Proven Code First](#use-built-in-and-proven-code-first)); any exception or new dependency is justified in the PR description.
- [ ] Changes are on a PR branch targeting `main` (never direct push) and stay inside a single module/scope.
- [ ] `Cargo.lock` is committed and up to date with `Cargo.toml`.
- [ ] `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`, `cargo build --release --locked`, C99 & C++17 staticlib smoke tests, `cargo deny --locked check`, `cargo mutants`, Miri on `keepasswm-core-ffi`, `python3 scripts/dev/check-pr-security-audit.py --self-test`, and `python3 scripts/dev/validate-cases.py` all pass.
- [ ] All GitHub CI checks, independent peer code review (all comments addressed or replied to), and required PR Security Audit(s) (`PASS` on current `HEAD`, `security-audit/transparent-review`) are green, with the PR handed to the maintainer (`action-required:human`) for final sign-off and merge.

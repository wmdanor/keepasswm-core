## Change Summary
<!-- Describe what changed, why, which module or FFI boundary was touched, and any deviations from the plan or tool expectations. -->

## Regression Tests & Verification
- [ ] Unit / shared-case / property tests added or updated
- [ ] `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets --locked -- -D warnings` pass
- [ ] `cargo test --workspace --locked`, `cargo build --release --locked`, and C99 header/staticlib smoke test pass
- [ ] `cargo deny --locked check`, `cargo mutants`, and Miri (`keepasswm-core-ffi`) pass
- [ ] `python3 scripts/dev/check-pr-security-audit.py --self-test` passes
- [ ] No new dependency added without explicit justification above

## Type of Change
- [ ] Bug fix (non-breaking)
- [ ] Security / FFI hardening
- [ ] New module / rule change (expected-result changes explained above)
- [ ] Docs / CI / tests only

---

## Transparent Security Audit Template (Required PR Comments)
> Merging into `main` requires passing `security-audit/transparent-review` on the PR's **current** `HEAD` commit SHA: **full-risk PRs** require independent `PASS` audits from **two distinct providers** (`Audit-Role: peer` posted blind first, then `Audit-Role: author` revealed from its pre-committed sealed audit); **docs- or test-only PRs** (excluding workflow/agent governance and test build/config files) qualify for **`light` mode** (one independent non-author `Audit-Role: peer` `PASS` paired with an authorized `author:` handoff). See [`docs/CROSS_AGENT_WORKFLOW.md`](../docs/CROSS_AGENT_WORKFLOW.md). New commits require re-auditing. Final sign-off and merge are always done by the human maintainer (`action-required:human`).

```markdown
<!-- security-audit-report -->
## Security Audit
- **Audited-Commit:** `<40-char-head-sha>`
- **Audited-By:** `<antigravity|claude|codex|human>`
- **Audit-Role:** `<peer|author>`
- **Audit-Status:** `PASS`

### Scope & Threat Surface
- Audited diff, modified crates/modules, C ABI/FFI boundary, untrusted JSON inputs, and CI/supply-chain trust boundaries.

### Secrets, Memory & Clipboard
- Pointer validity, ownership/deallocation (`kpwm_core_free`), panic-across-FFI prevention (`catch_unwind`), Miri verification, and absence of secret leakage/logging.

### Input Validation & UI Safety
- Null/alignment checks, size caps (`KPWM_MAX_INPUT_BYTES`), strict UTF-8 & JSON schema validation (`deny_unknown_fields`, duplicate keys), and deterministic outputs.

### Regression Verification
- Verification commands and pass counts (`fmt`, `clippy`, `test`, `release` + C99 smoke test, `cargo-deny`, `cargo-mutants`, `miri`, `check-pr-security-audit.py --self-test`).

### Findings
- `None` (or detail findings with resolution verified in this PR).
```

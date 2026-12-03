# Verification report

## Rust

- `cargo fmt --all -- --check` — passed.
- `cargo test --locked --workspace` — passed: 120 tests across the workspace (core library 84; formatting 19; hash metadata 2; routing 2; server library 2; Axum integration 11).
- `cargo clippy --locked --workspace --all-targets -- -D warnings` — passed.
- `cargo build --locked --release -p email-forensics-server` — passed.
- Targeted D.7 tests cover repeated financial/email/IP/URL/domain/resource occurrences, HTML label ranges, contextual warnings and quotation scope, MBOX and embedded-message scope, and charset/transfer mapping precision.

## Angular and extension

- Angular architecture lint — passed.
- Angular tests — 26 passed in 5 files.
- Angular production build — passed (Angular 22.3.0).
- VS Code extension TypeScript check — passed.
- Extension tests — 3 passed.
- Extension-to-runtime bridge integration — passed with the staged runtime and synthetic Operation False Invoice evidence; session isolation and original-byte retrieval passed.

## Browser verification

- Development browser E2E — 4 passed, 0 failed after using the populated local Cargo cache and permitted loopback/Chromium execution.
- Packaged-runtime Chromium smoke — passed. It exercised the production Axum runtime, content/URL examination, EF-0013 supporting navigation, exact derived hyperlink-label selection, exact resource-attribute selection, evidence hashes, CSP and a browser request monitor that observed no external requests.
- VSIX archive validation (`unzip -t`) — passed.

## Integrity and rule registry

The Operation False Invoice EML fixture SHA-256 remained `f5d0f4200d9d654f1af77ebfd9fbbc8a5df530f18529bfc8418320b87913035d`; MD5 remained `eb8bed9f0483d4c155b34c0ab8b8118a`. The executable catalogue test passed and confirms the 13 registered rules; no rule IDs or versions changed.

## External gates

Fresh RustSec and npm advisory data remain unavailable because the configured environment has prior DNS/advisory-index access restrictions; no cached scan is treated as current clearance. Installed VS Code GUI, VSCodium and Code - OSS acceptance were not performed in this browser/runtime task. They remain separate release gates.

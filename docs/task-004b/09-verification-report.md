# 09 — Verification report

## Final automated results

- `cargo fmt --all -- --check`: passed.
- `cargo test --workspace --locked --offline`: passed, 59 tests across core, format, hash, routing, Axum security/API, plus doc tests (no doc tests defined).
- `cargo clippy --workspace --all-targets --locked --offline -- -D warnings`: passed.
- Angular `npm test`: 5 test files / 22 tests passed.
- Angular architecture lint and production build: passed; Angular 22.3.0 assets produced.
- Browser E2E `npm run test:e2e`: 4/4 passed. Includes browser evidence import, analysis, evidence navigation, attachment handling, origin/session isolation, editor pre-registration and production Axum/CSP behavior. No external evidence requests were observed.
- VS Code extension `npm run check`: passed; `npm test`: 3/3 extension tests passed (auto-open, highlighting and security).
- Packaged-runtime browser smoke against the final runtime: passed. The rebuilt runtime imported/analyzed evidence and rendered the Authentication view; the synthetic runtime message SHA-256 was `b17e42cfe2a765f9ba3d2daa5e206d18c250c4ad05929eff7fb39e613a75be83` and remained unchanged. Final Authentication screenshots were recaptured against this runtime.
- Packaged extension bridge integration: passed session exchange, registration/hash, listing, legacy analysis adapter, artefact/source retrieval and cross-session denial.
- VSIX archive: `unzip -t` passed. Packaged `ui/index.html` SHA-256 matches the durable runtime's file (`900c1f970adab0ff90879564ad3ac90402f3ffd14e9de2ae1ec6d1e4878d8d20`). The package contains the Angular entrypoint/chunks, extension bundle and Rust server.

## Fixture integrity

All four committed Operation False Invoice copies (Rust, two UI fixtures and extension) match SHA-256 `f5d0f4200d9d654f1af77ebfd9fbbc8a5df530f18529bfc8418320b87913035d` and MD5 `eb8bed9f0483d4c155b34c0ab8b8118a`. The analysis and package workflows did not modify them.

## Screenshots

Genuine Playwright screenshots from the development browser and packaged runtime are in `email-forensics-ui/docs/screenshots/task-004b/`: authentication identity/results, light/dark themes, narrow viewport and selected finding views. They are browser/runtime screenshots, not installed-editor GUI screenshots.

## Dependency advisories

- Fresh `cargo audit` could not obtain/lock the advisory database: first the default `/home/sedem/.cargo/advisory-db.lock` was read-only, then a fresh database attempt failed DNS resolution for GitHub. No fresh Rust advisory status is claimed.
- UI `npm audit --omit=dev --json` failed with `EAI_AGAIN` resolving `registry.npmjs.org`; current UI advisory status is unverified.
- Extension `npm audit --omit=dev --json` completed with zero reported production advisories (one production dependency); development dependencies were omitted. This is not a full dependency audit.
- The new `idna` dependency is pinned to 1.1.0 (`MIT OR Apache-2.0`) and was compiled offline; a current advisory check remains outstanding.

## Installed-editor acceptance

The environment exposes `code --version` 1.148.0, but this task did not perform installed-editor GUI acceptance because the available computer-use interface supports browsers only. The VSIX archive and browser/runtime integration do not substitute for GUI acceptance. Microsoft VS Code and VSCodium GUI gates remain open; Code - OSS/derivative compatibility is unverified.

## Packaging

- Durable runtime: `email-forensics/target/task-004b/runtime/linux-x86_64-final2/` (Rust server 3,460,896 bytes; UI assets staged alongside it).
- Linux x86-64 VSIX: `vscode-email-forensics/email-forensics-0.1.0.vsix` (3,092,687 bytes). The earlier package was 2,946,810 bytes, so the increase is 145,877 bytes (~4.9%). `unzip -t` passed.

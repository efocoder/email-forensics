# 09 — Verification report

## Rust

- `cargo fmt --all -- --check`: passed on the final Rust tree.
- `cargo test --workspace --locked`: passed, 28 tests total (10 core unit, 5 core integration, 2 server unit, 11 API integration, 0 doc tests).
- `cargo clippy --workspace --all-targets --locked -- -D warnings`: passed.
- Typed API integration checks verified metadata, stable EF identifiers and findings through `/analysis`.

## Angular and extension

- Angular unit tests: 22 passed.
- Angular architecture lint: passed.
- Angular production build: passed (Angular build output emitted to `email-forensics-ui/dist/email-forensics-ui`).
- VS Code extension strict TypeScript checks and tests: passed during Phase A; parity check passed after retiring grammar source.
- Chromium E2E: 4 browser workflows passed during Phase A; the final packaged-runtime browser workflow also passed through typed Analysis and supporting-source navigation.
- Installed Microsoft VS Code/VSCodium GUI acceptance: not run in this environment.

## Packaging and integrity

Final Rust runtime rebuilt at `/tmp/email-forensics-runtime-task004a1-final2` (3,125,760-byte server executable plus Angular `ui/`). Final Linux x86-64 VSIX: `vscode-email-forensics/email-forensics-0.1.0.vsix` (2,946,810 bytes). `unzip -t` passed; its 41-file archive contains the runtime and Angular assets and no Zed, Tree-sitter, LSP or WASM artifact. The packaged-runtime Chromium workflow passed against the final runtime and checked session launch, original hashes, typed Analysis, source navigation and attachment download. The extension bridge smoke passed session exchange, import/hash, metadata, real analysis, artefact/source retrieval and cross-session denial.

Operation False Invoice synthetic fixture SHA-256 remained `f5d0f4200d9d654f1af77ebfd9fbbc8a5df530f18529bfc8418320b87913035d` after the final checks.

## Advisory checks and blockers

- Fresh npm advisory query blocked by npm registry DNS `EAI_AGAIN registry.npmjs.org`.
- Fresh Rust advisory query blocked by Cargo advisory DB lock under read-only `/home/sedem/.cargo`; the earlier cached result is not claimed current.
- The typed Rust report, registered rule catalogue parity test, API path and Angular service tests passed. Genuine final packaged-browser screenshots are in the UI repository `docs/screenshots/task-004a1/`. Installed-editor tests remain a release gate.

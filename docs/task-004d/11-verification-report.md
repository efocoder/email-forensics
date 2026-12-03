# Verification report

## Passed

- `cargo fmt --all --check`.
- `cargo test --workspace --locked --offline` (full workspace; all tests passed, including core content tests and 11 Axum API integration tests).
- `cargo clippy --workspace --locked --offline -- -D warnings`.
- UI `npm test -- --watch=false`: 5 files, 22 tests passed.
- UI `npm run lint` and `npm run build` (Angular 22.3.0).
- VS Code extension `npm run check`, `npm test`: 3 tests passed; workspace parity script passed.
- Packaged runtime browser test: passed using local loopback and system Chromium. It verified Message display, URL inventory, EF-0009 details, themes/narrow layout, no external requests, and evidence SHA-256 preservation. Five genuine screenshots were captured.
- Retained UI browser E2E: 4/4 passed. An existing ambiguous production heading selector was scoped to the selected-message region; assertions were not removed or relaxed.
- VS Code extension bridge: passed session exchange, evidence import/hash, metadata list, analysis, artefact/source retrieval and cross-session denial.
- Rust packaged runtime built at `target/task-004d/runtime/linux-x86_64-final` using cached `~/.cargo` because the task-local Cargo cache lacks the newly locked `multiversion` dependency metadata.
- VSIX packaging completed at sibling extension path. Zip archive validation and size checks are in the completion report after final checks.

## Not performed / not verified

- Installed VS Code/VSCodium/Code - OSS GUI acceptance.
- Fresh Rust/npm advisory database refresh. `cargo audit` attempted to refresh but its local advisory lock path is read-only. Fresh `npm audit` failed to resolve `registry.npmjs.org` (`EAI_AGAIN`). `npm audit --offline` returned zero vulnerabilities from available cache metadata only; this is not current advisory clearance.
- Full standards-complete HTML, URL, social-engineering or source-span ground truth.
- Fresh extension-host test in an installed editor.

The task did not establish a comprehensive no-network audit of the whole process; the synthetic browser fixture asserted that no non-loopback browser requests occurred during the tested flow.

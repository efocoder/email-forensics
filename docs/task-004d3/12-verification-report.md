# Verification report

Verification executed in this increment:

- `cargo fmt --all -- --check` — passed.
- `cargo clippy --workspace --locked --all-targets -- -D warnings` — passed.
- `cargo test --workspace --locked` — passed: 55 core unit tests, 1 evidence-format integration test, 19 formatting tests, 2 hash tests, 2 routing tests, 2 server unit/security tests, 11 Axum API integration tests; 92 tests total, no failures. The final test run included contextual relationship, resource bound, amount extraction and payment negation regressions.
- UI `npm test` — 22 tests passed; `npm run lint` and `npm run build` passed. A later evidence-selection reset and contextual-observation layout change were rebuilt and are covered by the packaged runtime flow.
- UI `npm run test:e2e` — 4/4 passed after setting `CARGO_HOME=$HOME/.cargo`; first attempt used the package script's incomplete offline cache and failed, then loopback binding was blocked in the sandbox. The rerun with available Cargo cache and approved loopback access passed.
- Packaged runtime browser smoke — passed after build, including source-hash integrity and no-external-request assertions; D.3-specific UI assertions and screenshots are included.
- Extension `npm test` — 3 tests passed. Workspace parity passed. Runtime bridge test and final VSIX build are tracked separately in completion report.

Fresh advisory verification and installed editor GUI acceptance remain outstanding. The browser screenshots are implementation captures, not VS Code/VSCodium GUI evidence. See completion report for exact package, advisory and editor status.

Dependency advisory checks were attempted with `cargo audit --file Cargo.lock` and `npm audit --json`. Cargo advisory refresh could not obtain an exclusive lock at read-only `/home/sedem/.cargo/advisory-db.lock`; npm audit could not resolve `registry.npmjs.org` (`EAI_AGAIN`). These are not fresh security clearances.

Only the Microsoft VS Code CLI was located (`code --version`: 1.148.0). No installed GUI verification was performed; VSCodium and Code - OSS commands were not found. Do not treat this as editor acceptance. The extension repository still has no HEAD commit, and no history changes were made.

The final packaged-browser flow also exercised the preserved payment scenario, an explicit credential-code request (EF-0011), and security-awareness warnings. Warning/prohibition observations were shown in Indicators and EF-0011 was absent. The flow checked the source hashes and observed no external page requests. Genuine captures are in `email-forensics-ui/docs/screenshots/task-004d3/`.

Extension verification: `npm test` passed 3/3 (including highlighting/security tests); `node scripts/check-workspace-parity.mjs` passed; `node scripts/test-bridge-runtime.mjs` passed session exchange, evidence import/hash, analysis, retrieval and cross-session denial. The final VSIX archive passed `unzip -t` and includes the Linux x86-64 runtime and production UI. No editor GUI was launched for native acceptance.

A focused negation regression also confirms that explicit prohibitions against payment and use of changed bank details do not trigger EF-0012/EF-0013.

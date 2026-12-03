# Verification report

## Passed checks

- `cargo fmt --all` — completed.
- `CARGO_HOME=$HOME/.cargo cargo test --workspace --locked --offline` — passed: core library 46, core integration groups 1 + 19 + 2 + 2, server library 2, Axum integration 11; 83 tests total, no failures.
- `CARGO_HOME=$HOME/.cargo cargo clippy --workspace --all-targets --locked --offline -- -D warnings` — passed.
- Angular `npm test -- --watch=false` — 5 test files, 22 tests passed.
- Angular `npm run lint` — passed.
- Angular `npm run build` — passed (Angular 22.3.0 production assets). The build includes TypeScript compilation.
- Browser end-to-end `CARGO_HOME=$HOME/.cargo npm run test:e2e` — 4/4 passed. An initial sandbox attempt could not resolve Cargo metadata in the repository-local cache; rerunning with the populated Cargo home passed.
- Packaged-runtime browser test — passed, including actual D.2 synthetic fixture, static form/resource presentation, relative base resolution, hostname-like userinfo and EF-0010 finding. The test asserted no external requests and retained evidence hashes. Seven genuine browser screenshots were written to `email-forensics-ui/docs/screenshots/task-004d2/`.
- Extension `npm test` — 3/3 tests passed; strict TypeScript compilation and build passed. Workspace highlight parity script passed.
- Extension bridge/runtime integration — passed, including evidence import/hash, metadata, analysis, artefact/source retrieval and cross-session denial.
- Runtime packaging — passed at `email-forensics/target/task-004d2/runtime/linux-x86_64-final/`. Binary is 5,045,720 bytes; UI tree is about 770 KiB.
- VSIX package — zip integrity passed; 41 entries, 3,653,754 bytes. A package inspection found no Zed, Tree-sitter or LSP artifacts.
- Operation False Invoice fixture SHA-256 remains `f5d0f4200d9d654f1af77ebfd9fbbc8a5df530f18529bfc8418320b87913035d`; MD5 remains `eb8bed9f0483d4c155b34c0ab8b8118a`. Rust, Angular and extension fixture copies have identical SHA-256.
- D.2 browser fixture SHA-256 before and after packaged examination: `b17e42cfe2a765f9ba3d2daa5e206d18c250c4ad05929eff7fb39e613a75be83`.

## Not passed / unavailable release gates

- Fresh `cargo audit` attempted. It could not acquire `/home/sedem/.cargo/advisory-db.lock` because that path is read-only. No fresh Rust advisory result is claimed.
- Fresh `npm audit --audit-level=moderate` attempted in both UI and extension repositories. Both were blocked by DNS `EAI_AGAIN registry.npmjs.org`; no current npm advisory result is claimed.
- VS Code CLI 1.148.0 is installed, but installed-editor GUI acceptance was not executed. CLI availability, browser screenshots and VSIX validation are not GUI acceptance evidence. VSCodium and Code - OSS were not verified.
- The extension repository still has no HEAD commit (`git rev-parse --verify HEAD` reports no revision); task work remains uncommitted and no history was created.

## Security observations

The packaged browser flow recorded no external requests while examining the D.2 fixture. Tests covered exact evidence hashes. No URL fetch/DNS client or content execution path was added. Fresh dependency security status remains unknown due the blockers above.

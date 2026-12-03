# Verification report

## Executed

- `cargo fmt --all` — applied formatting.
- `cargo test --workspace --locked --offline` — passed: 68 Rust tests total (31 core unit, 1 format integration, 19 formatting integration, 2 hash, 2 routing, 2 server unit, 11 API integration); doc tests had no cases.
- `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` — passed.
- UI `npm test -- --watch=false` — passed: 22 tests across 5 files.
- UI `npm run lint` — passed architecture checks.
- UI `npm run build` — passed; Angular 22.3 production bundle built.
- UI `npm run test:e2e` — passed 4/4 Chromium scenarios: evidence import/analysis/source/attachment flow, origin and session restrictions, editor registration and production Axum hosting/CSP.
- UI packaged-runtime smoke — passed against the release runtime; verified hop ordering, negative interval, expanded attribution details, EF-0006 source navigation and unchanged synthetic evidence hash. It generated screenshots.
- Extension `npm run check` and `npm test` — passed strict TypeScript and 3 tests (custom editor, highlighting, security).
- Extension bridge-runtime integration — passed evidence registration/hash, listing, analysis, artefact/source retrieval and cross-session denial.
- `node scripts/check-workspace-parity.mjs` — passed header inventory and byte-identical CRLF fixture parity.
- Extension `npm run package` — produced a valid VSIX; `unzip -t` passed and packaged runtime executable/UI matched the runtime stage.

## Remaining acceptance checks

Installed VS Code/VSCodium/Code - OSS GUI checks were not executed; no installed-editor acceptance is claimed.

## Evidence hashes

The synthetic routing fixture is hash-checked before and after packaged-runtime analysis. Operation False Invoice fixture copies in Rust, UI (two copies) and extension all retained SHA-256 `f5d0f4200d9d654f1af77ebfd9fbbc8a5df530f18529bfc8418320b87913035d` and MD5 `eb8bed9f0483d4c155b34c0ab8b8118a`.

## Dependency advisories

`cargo audit` could not refresh its database because it could not acquire `/home/sedem/.cargo/advisory-db.lock` on a read-only path. `cargo audit --no-fetch --stale` scanned 105 lockfile dependencies using the cached database; it emitted no vulnerability findings but did report a crates.io index lock warning. `npm audit --offline --json` reported zero advisories across 447 dependencies using local cache data. A fresh npm audit failed because `registry.npmjs.org` DNS resolution returned `EAI_AGAIN`. Cached checks are not fresh advisory clearance.

## Packaging measurements

- Runtime: `email-forensics/target/task-004c/runtime/linux-x86_64-final` (4.2 MiB directory; executable 3,565,624 bytes).
- VSIX: `vscode-email-forensics/email-forensics-0.1.0.vsix` (3,140,757 bytes; ZIP integrity verified).

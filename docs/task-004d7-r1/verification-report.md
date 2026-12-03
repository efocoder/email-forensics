# Verification report

## Operation False Invoice observations

The preserved fixture's SHA-256 was `f5d0f4200d9d654f1af77ebfd9fbbc8a5df530f18529bfc8418320b87913035d`; MD5 was `eb8bed9f0483d4c155b34c0ab8b8118a`. Both remained unchanged after browser examination.

The typed analysis/API response and Authentication view displayed:

- SPF `fail`, reported by `mx.acity-lab.example`, with `smtp.mailfrom=relay.example.net`.
- DKIM `none`, reported by `mx.acity-lab.example`.
- DMARC `fail`, with `header.from=supplier.example`.
- From `accounts@supplier.example`, Reply-To `payments@relay.example.net`, and Return-Path `bounce@relay.example.net`.
- SPF strict comparison `not_aligned`; relaxed comparison `indeterminate`.
- No ARC header observations, accurately reflecting the fixture.

The Authentication view was opened directly without first opening Analysis. Selecting an Authentication-Results observation navigated to its supporting header. Separate synthetic tests showed multiple reporting services, pass/softfail outcomes, sender identities, strict alignment and correct state replacement. The no-authentication fixture retained its sender identity and showed the not-reported state. The simulated API failure showed an error and no false empty-evidence claim. MBOX message switching selected only the chosen message's observations.

## Tests and builds

- Before correction, the new bridge allowlist regression assertion failed: `/analysis` was rejected (`false !== true`). After correction, `npm run check && npm test` passed; 3 extension tests passed.
- Extension bridge/runtime integration passed against the R1 runtime. It verified typed SPF/DKIM/DMARC results, From/Reply-To/Return-Path identities, alignment arrays, the legacy `/analyse` alias, evidence hash, original-byte retrieval and cross-session denial.
- `cargo fmt --all -- --check` passed.
- `cargo test --locked --workspace` passed: 121 tests (84 core unit, 1 evidence-format, 19 formatting, 2 hash metadata, 2 routing, 2 server unit and 11 Axum integration).
- `cargo clippy --locked --workspace --all-targets -- -D warnings` passed.
- `cargo build --locked --release -p email-forensics-server` passed.
- Angular architecture lint passed; 26 Angular tests passed; Angular 22.3.0 production build passed.
- Existing development browser E2E passed: 4/4. New packaged-runtime Authentication browser regression passed and verified result values, identities, alignment, source navigation, EML/MBOX isolation, loading/empty/error behavior, fixture hashes and no non-loopback requests.
- `unzip -t` passed for the rebuilt VSIX.

## Screenshots

Genuine packaged-runtime Chromium captures are under `email-forensics-ui/docs/screenshots/task-004d7-r1/`:

- Operation False Invoice Authentication view and detailed results, dark theme.
- Multiple-service Authentication view, dark and light themes.
- No authentication reports state.

These are packaged-browser screenshots, not installed-editor GUI acceptance evidence.

## Packages and remaining gates

- Runtime: `email-forensics/target/task-004d7-r1/runtime/` (Linux x86-64 executable and Angular UI).
- VSIX: `vscode-email-forensics/email-forensics-0.1.0.vsix`.
- Remaining limitations: the service reports header claims; it does not independently verify SPF, DKIM, DMARC or ARC. Existing conservative parser limitations remain.
- Installed VS Code/VSCodium/Code - OSS GUI acceptance and fresh RustSec/npm advisory verification remain independent release gates. They were not cleared by this browser and bridge verification.

The 13 operational rules and all 39 accepted TASK 004D criteria remain unchanged.

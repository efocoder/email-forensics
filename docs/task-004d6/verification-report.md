# Verification report

## Rust

Executed in `email-forensics`:

- `cargo fmt --all` — passed.
- `cargo fmt --all -- --check` — passed before the last test-only additions; the final full command ran `cargo fmt --all` first.
- `cargo test --workspace --locked` — passed: 71 core unit tests, 1 format detection test, 19 formatting tests, 2 hash tests, 2 routing tests, 2 server security tests and 11 Axum integration tests (**108 total**).
- `cargo clippy --workspace --locked --all-targets -- -D warnings` — passed.
- `cargo build --release --workspace --locked` — passed.
- After the final `srcset` precision-label correction: targeted `extracts_static_html_links_forms_resources_and_never_runs_content` passed, and `cargo test --workspace --locked` passed again with **108 tests**. `cargo fmt --all` ran before that suite; strict Clippy and release build passed after the correction.

New targeted regressions verify malformed transfer content is marked incomplete, Windows-1252 text is decoded accurately, UTF-8 URL component spans slice the named representation, repeated HTML hrefs have separate ranges, HTML entity source values remain distinct from parser-decoded values, contextual excerpts slice their named decoded representation, and malformed HTML source alignment fails closed.

## Angular and packaged browser

- `npm test -- --watch=false` — passed, 26 tests.
- `npm run lint` — passed.
- `npm run build` — passed.
- `EMAIL_FORENSICS_RUNTIME_DIR=.../target/task-004d6/runtime CHROMIUM_PATH=/usr/bin/chromium-browser npm run test:runtime` — passed against the built packaged runtime after updating stale E2E expectations to the actual Body-first navigation behavior.
- Final packaged-runtime browser workflow was rerun after rebuilding the D.6 binary and VSIX — passed; source SHA-256 observed by the workflow: `b17e42cfe2a765f9ba3d2daa5e206d18c250c4ad05929eff7fb39e613a75be83`.
- `CHROMIUM_PATH=/usr/bin/chromium-browser npm run test:e2e` — attempted; all four development-browser cases were blocked before starting because Cargo offline resolution lacks the locked `multiversion` index/package required by `encoding_rs 0.8.41`. This is an environment/cache blocker, not a passing result. The separate packaged-runtime browser flow passed.

The packaged browser flow exercised exact HTML attribute navigation, URL/domain/form/resource observations, EF-0009 through EF-0013, Operation False Invoice, Body/Raw contributor selection, evidence hashes and external-request instrumentation. It observed no non-loopback browser requests. Screenshots were captured under `email-forensics-ui/docs/screenshots/task-004d6/`. This is packaged-browser evidence, not installed-editor GUI acceptance.

The first two browser attempts exposed outdated test expectations for URL selection; the assertions were corrected to verify the current contextual Body navigation and the final workflow passed. No application behavior was weakened to make the test pass.

## Extension and packages

- `npm test` — passed, 3 extension tests.
- `npm run check` — passed strict TypeScript checking.
- `node scripts/check-workspace-parity.mjs` — passed.
- `unzip -t email-forensics-0.1.0.vsix` — passed.
- `npm run test:bridge-runtime` with the task runtime and Operation False Invoice — passed session exchange, evidence import/hash, metadata, real analysis, artefact retrieval, original-byte retrieval and cross-session denial.

The browser and bridge commands need loopback listeners. Sandboxed attempts returned `EPERM`; the same tests then passed when run with the authorized loopback test permission.

Final package sizes after the last rebuild: runtime staging directory **6,106,077 bytes**; VSIX **3,773,160 bytes**. The rebuilt VSIX archive passed `unzip -t`.

## Integrity and security

The Operation False Invoice fixture was independently checked before packaged-runtime examination:

- SHA-256: `f5d0f4200d9d654f1af77ebfd9fbbc8a5df530f18529bfc8418320b87913035d`
- MD5: `eb8bed9f0483d4c155b34c0ab8b8118a`

The packaged browser workflow also verified the copied evidence hash after examination. The workflow's request instrumentation observed zero non-loopback page requests for the fixtures it exercised. This is bounded test evidence and not a claim about untested environments.

## Release-only gates

Fresh RustSec and npm advisory verification remain blocked by the previously recorded DNS failures (`github.com` and `registry.npmjs.org`). The network state did not change, so the identical refresh was not repeated. Cached results are not reported as current clearance.

Installed-editor GUI acceptance remains unverified. D.5 recorded a restricted VS Code launch failure (`uv_interface_addresses`) and no inspectable GUI workflow; VSCodium and Code - OSS were unavailable. D.6 browser acceptance does not change that status. See [the manual editor checklist and gate status](remaining-limitations-and-scope-decisions.md).

# Verification report

## Rust

Passed:

- `cargo fmt --all -- --check`
- `cargo clippy --workspace --locked --all-targets -- -D warnings`
- `cargo test --workspace --locked`

The workspace run passed 63 core unit tests, 1 format-detection test, 19 formatting tests, 2 hash tests, 2 routing tests, 2 server/security tests and 11 API integration tests: **100 tests total**. New coverage verifies extraction-time URL ranges, two repeated URL occurrences, Operation False Invoice URL contributors, forwarded-context classification, and API serialization.

## Angular and browser

`npm test -- --watch=false` passed **26 tests**. `npm run lint` and `npm run build` passed. The packaged-runtime Chromium workflow passed against `target/task-004d5/runtime/`: it exercised Operation False Invoice findings, decoded selections, QP and Base64 Raw encoded contributor highlights, Body restoration, no external page requests, and SHA-256/MD5 fixture checks. Genuine captures are in the UI repository's `docs/screenshots/task-004d5/`.

The test flow explicitly reported the fixture hash unchanged. Independently rechecked fixture SHA-256: `f5d0f4200d9d654f1af77ebfd9fbbc8a5df530f18529bfc8418320b87913035d`; MD5: `eb8bed9f0483d4c155b34c0ab8b8118a`.

## Extension and packages

Extension `npm test` passed 3 tests; `npm run check` passed. Workspace parity passed. Bridge-runtime integration passed session exchange, evidence import/hash, metadata, real analysis, artefact retrieval, original-byte retrieval and cross-session denial. `unzip -t` passed. The runtime UI matches the Angular browser build. Runtime browser smoke passed.

The updated runtime directory is 6,046,775 bytes; its Linux x86-64 executable is 5,225,536 bytes. The VSIX is 3,737,700 bytes.

## Advisory and installed editor

Fresh Rust advisory refresh in a writable copy of the local database failed because DNS could not resolve `github.com`. Fresh `npm audit` with a task-local cache failed with `EAI_AGAIN` for `registry.npmjs.org`. No fresh advisory results are claimed.

VS Code 1.148.0 installed the VSIX into an isolated temporary profile, and the extension appeared in `--list-extensions`. Opening the fixture from the isolated CLI did not provide an inspectable GUI session; the restricted first attempt reported `uv_interface_addresses returned Unknown system error 1`. The escalated launch produced editor logs, but there was no verified GUI screenshot or observed custom-editor workflow. VSCodium and Code - OSS commands were unavailable. Installed-editor acceptance is not complete.

## Scope not verified by this report

There are no D.5 tests demonstrating exact html5ever source spans, general non-UTF-8 original-byte mappings, MBOX/embedded-message reversible container maps, all-artefact exact occurrence provenance, or complete contextual quote/signature classification. These remain partial in the acceptance matrix.

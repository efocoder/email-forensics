# 09 — Test coverage and fixture assessment

## Existing coverage

| Layer | Tests/fixtures | Verified scope | Missing coverage |
|---|---|---|---|
| Rust core | tests/formatting.rs; core evidence_format.rs, routing.rs, hash_metadata.rs | structured formatting, nested MIME/boundaries, safe names, EMLX/MBOX basic framing, route endpoint association, hashes | parser fuzzing, broader RFC corpus, duplicate/IDN/auth/body/URL edge cases |
| Axum | server api_integration.rs and server unit tests | real parser/API import, findings fixture, session, host/origin, bounds, attachment, refs, isolation | adversarial parser corpus, typed parse failure states, schema snapshots |
| Angular | Vitest app specs for header format, local-message, import, source viewer, API | display formatting, scalar-to-UTF16 refs, import, body/MIME/routing display | backend/UI semantic parity and decoded body provenance |
| Chromium | investigation.test.mjs, lsp-launch.test.mjs, packaged-runtime.mjs | browser workflow, hostile origin/session, source selection, CSP/assets, bridge protocol, package smoke | does not test native editor GUI; limited rule ground truth |
| VS Code | extension Node tests, TS checks and grammar/token tests | editor policy, bridge/runtime/security helpers | current VSIX native token rendering, latest complete GUI/multi-tab/theme acceptance |
| Zed/Tree-sitter | grammar corpus/query and LSP smoke/protocol tests | syntax scopes and protocol behavior | current integrated installed-Zed GUI and latest package workflow |

Current commands/counts are in 01-baseline-implementation-status.md: Rust 51; Angular 21; Chromium 5 workflows; packaged runtime 1; VS Code Node test groups 3. Zed and Tree-sitter tests were not rerun in this audit.

## Fixture ground truth

Synthetic fixtures include suspicious.eml, legitimate.eml, payment-multipart.eml, Operation False Invoice highlighting content copied across repositories, MBOX samples and converted-msg.eml. Several have recorded hashes and expected UI/source behavior. There is no uniform fixture manifest declaring all positive and negative rules, exact expected source ranges, priority/confidence, alternatives and limitations. A converted EML fixture does not prove binary MSG support.

## Recommended fixture manifest

Record fixture ID/scenario, synthetic-only statement, exact filename, SHA-256/size, detected format, expected parser properties, each rule state (triggered/not-triggered/not-applicable/insufficient/error), source-reference precision and ranges, priority/confidence rationale, plausible alternatives, negative expectations and known parser limitations. CI should hash exact committed bytes; do not normalize line endings.

Test count does not imply forensic correctness. Every rule needs positive, negative, malformed, boundary and plausible-legitimate cases.

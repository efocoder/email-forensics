# 01 — Baseline implementation status

Audit snapshot: 2026-12-02. All repositories were on branch `main` except `vscode-email-forensics`, which had no `HEAD` commit at inspection. Working trees were dirty; the following state is a read-only inventory and includes pre-existing user changes.

| Repository | Branch | HEAD | Worktree state |
|---|---|---|---|
| `email-forensics` | `main` | `6f331e4c155c75a64b3107d3ae4a01b1ab730a26` | Modified tracked and untracked files, including the preceding TASK 003H work and MD5 addition |
| `email-forensics-ui` | `main` | `756cbd39dd767cb206e3655727151d060f4bbdc2` | Modified/untracked UI, tests, docs and screenshots |
| `tree-sitter-email` | `main` | `eff38cfefa7a129347168bb40b277643f2982160` | Modified docs/build metadata |
| `zed-email-forensics` | `main` | `2ab15187ced442bb8eebb2cdad4a920da219a49b` | Modified extension/docs/scripts and synthetic fixture |
| `vscode-email-forensics` | uncommitted repository; no `HEAD` | unavailable | Files present as untracked; no commit identity can be reported |

The unexpected dirty state is not attributed to this audit. No resets, checkouts or clean operations were used.

## Technical baseline

- Rust workspace: edition 2024, `rust-version = 1.85`, resolver 3; crates are `email-forensics-core` and `email-forensics-server`, plus root `email-forensics-lsp` binary. Cargo dependencies are exact-pinned; core uses `base64 0.22.1`, `serde 1.0.229`, `serde_json 1.0.151`, `sha2 0.10.9`, `md-5 0.10.6`, `regex 1.13.1`; server uses Axum 0.8.9, Tokio 1.54.1 and UUID 1.29.1. These are the local lockfile versions, not latest-version claims.
- Angular manifest baseline: Angular/CDK 22.3.0 and RxJS 7.8.2. The shared UI is `email-forensics-ui`.
- Runtime: compiled Axum binary plus sibling `ui/` static assets; loopback-only service, in-memory session evidence.
- Local runtime at audit: `/tmp/email-forensics-runtime-task003h-md5` (Linux x86-64 development artifact).
- Local VSIX at audit: `vscode-email-forensics/email-forensics-0.1.0.vsix`; archive validation passed. This package is local, unpublished.
- Zed integration is an extension/LSP adapter with protocol/browser launch coverage. Latest installed Zed GUI workflow was not verified in the current task run.
- VSCodium GUI was previously verified for the TASK 003B custom editor, but later native highlighting/current build GUI acceptance is documented as unverified. Microsoft VS Code was not installed/tested.

## TASK 003C and TASK 003H acceptance status

The existing reports record progression approval into TASK 003 work and successful browser/runtime acceptance of the shared Angular flows. The TASK 003H addendum is verified by current automated browser and packaged-runtime tests, including Metadata/Message/MIME and routing-card presentation. It is not full current-package editor-GUI verification.

Outstanding integration acceptance blockers:

- No current installed-editor GUI verification for the just-built VSIX or Zed package, including opening current fixture, native source/editor switching and current release Webview behavior.
- TASK 003C final acceptance has no separate source-of-truth completion report located during this audit; therefore its installed-editor acceptance is not independently established here.
- Cross-editor screenshots and current native syntax highlighting remain distinct from Chromium/extension-host unit tests.

## Verification executed for this baseline

Commands and results for this snapshot:

- Rust `cargo fmt --all -- --check`: passed.
- Rust `cargo test --locked --offline --workspace`: 51 passed, 0 failed, 0 skipped.
- Rust `cargo clippy --locked --offline --workspace --all-targets -- -D warnings`: passed.
- Angular `npm test -- --watch=false`: 21 passed, 0 failed, 0 skipped.
- Angular `npm run lint`: passed; `npm run build`: passed.
- Chromium `CHROMIUM_PATH=/usr/bin/chromium-browser npm run test:e2e`: 5 workflows passed (4 investigation/security/hosting and 1 LSP launch), 0 failed/skipped.
- Packaged runtime `EMAIL_FORENSICS_RUNTIME_DIR=/tmp/email-forensics-runtime-task003h-md5 CHROMIUM_PATH=/usr/bin/chromium-browser npm run test:runtime`: passed, preserving fixture SHA-256 `b17e42cfe2a765f9ba3d2daa5e206d18c250c4ad05929eff7fb39e613a75be83`; this run also asserted SHA-256 and MD5 display from the release package.
- VS Code extension `npm test`: 3 test-file groups passed; `unzip -t email-forensics-0.1.0.vsix`: passed.
- Tree-sitter `make validate && make test && make test-highlights`: passed; 64 corpus parses, 16 structure tests, 7 incremental tests, 19 format tests, scanner corruption/truncation checks and 10 highlight-query tests.
- Zed `make validate && make test`: passed; project validation reports extension validation passed (GUI explicitly not exercised).
- Rust advisory scan `cargo audit --no-fetch --stale --db /home/sedem/.cargo/advisory-db`: cached database commit dated 2026-12-01, 1,594 advisories, 81 crate dependencies, 0 vulnerability records and 0 advisory warnings. It was not fetched/refreshed and cargo emitted a crates.io index lock warning; see document 08.

Tests were run against the observed dirty worktree; they do not imply that files are committed or that editor GUI gates are complete.

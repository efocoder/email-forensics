# 01 — Editor decommissioning assessment

## Decision and target

The project owner discontinued Zed. Active editor targets are Microsoft VS Code, VSCodium and Code - OSS; Cursor, Windsurf and other derivatives remain compatibility targets until individually tested. The active extension uses standard VS Code APIs. Rust remains editor-independent and Angular remains the shared workspace.

## Consumer assessment and disposition

- `zed-email-forensics` was exclusively an editor adapter. Its uncommitted source was preserved in `/tmp/task-004a1-retired-components/zed-source.tar.gz` (SHA-256 `e5a25d84d2eada544f9fe94e9975ac9122462742b45dce0692140d2d0e189a34`) before its workspace directory was removed.
- `tree-sitter-email` had no non-Zed consumer. Its source was preserved in `/tmp/task-004a1-retired-components/tree-sitter-email.tar.gz` (SHA-256 `040e7b0b620d14780f39eeb7d20aa72787203559367e1869d61c9ddc5e2ef0fb`). Shared semantic categories and requirements remain specified in `docs/EMAIL_HIGHLIGHTING_SPEC.md` and the Rust-owned category inventory.
- The Rust stdio LSP, its crate target, smoke script and Zed launch path were exclusively for the retired adapter and removed. Axum, evidence registration, source references and secure attachment extraction remain.
- The Tree-sitter parity consumer was migrated to `docs/email-header-categories.json`; Rust, VS Code and Angular parity checks remain.

## Acceptance boundary

Active-tree decommissioning and automated checks are complete; installed-editor GUI acceptance is not. Microsoft VS Code and VSCodium GUI acceptance remain outstanding. Code - OSS and other derivatives are compatibility targets until tested. Historical reports remain unchanged and continue to document their historical Zed work.

# TASK 004A amendment — editor support strategy

This amendment records the project owner's subsequent decision in TASK 004A.1 to discontinue Zed after the TASK 004A baseline was established. It does not change the historical baseline or imply that Zed was never supported.

The recoverable archives' actual SHA-256 values are: `zed-source.tar.gz` — `e5a25d84d2eada544f9fe94e9975ac9122462742b45dce0692140d2d0e189a34`; `tree-sitter-email.tar.gz` — `040e7b0b620d14780f39eeb7d20aa72787203559367e1869d61c9ddc5e2ef0fb`.

- Active supported editor targets are Microsoft VS Code, VSCodium and Code - OSS. Other VS Code derivatives are compatibility targets pending actual verification.
- The `zed-email-forensics` and `tree-sitter-email` active workspace directories were removed after preserving their local source in `/tmp/task-004a1-retired-components/`. Tree-sitter had no retained non-Zed consumer; useful category and semantic highlighting requirements were migrated to the active Rust/VS Code/Angular specification.
- The stdio LSP crate, launch path, LSP smoke test and editor-only workflow were removed. Axum, the evidence engine, source references and secure extraction remain.
- Active acceptance gates now concern retained VS Code-compatible integrations. Installed-editor GUI and fresh advisory checks remain unverified.
- Subsequent analysis architecture remains editor-independent in Rust with a shared Angular client and a VS Code adapter. The typed analysis contract from TASK 004A.1 is an implementation amendment; it does not retroactively alter the TASK 004A audit findings.

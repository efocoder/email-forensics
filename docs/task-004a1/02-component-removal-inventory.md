# 02 — Component removal inventory

| Removed from active tree | Reason | Preserved or migrated functionality |
|---|---|---|
| `zed-email-forensics/` | User discontinued Zed; adapter only | Recoverable source archive; shared highlighting remains in the semantic specification and active consumers |
| `tree-sitter-email/` | Confirmed no non-Zed consumer | Recoverable grammar archive; category inventory and parity tests retained |
| Rust stdio LSP target and `src/main.rs` | Used only for the retired adapter | Axum registration, evidence and source-reference services retained |
| LSP smoke script and LSP-only UI browser test | Tested removed transport | Browser and VS Code host tests retained |
| LSP-only dependencies/workspace target | No remaining consumer | Cargo lock regenerated for the retained workspace |

The benchmark moved under `crates/core/benches`. The semantic category JSON and parity script remain in the active repositories. Archives under `/tmp/task-004a1-retired-components/` preserve source and uncommitted work. No remote repository, Git history, unrelated workspace directory or system software was modified. Untracked VS Code extension repository files were retained.

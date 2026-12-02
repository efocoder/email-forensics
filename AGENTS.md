# Agent instructions

- Keep the forensic core independent of Zed, Tree-sitter, network and UI APIs. This workspace also contains the companion standard LSP process and Axum loopback adapter; do not move forensic parsing/analysis into those adapters.
- Do not add a user-facing CLI. The LSP binary is launched by an editor using stdio. Its explicit workspace-launch code action may start the packaged Axum service on loopback only, and only register the selected original email through the protected editor capability.
- Preserve immutable source bytes. Formatting and extraction must create derivatives and must never overwrite source or extracted files.
- Hash exact source bytes and extracted bytes. Refuse file actions when the open snapshot does not match disk.
- Treat all headers, MIME metadata and filenames as untrusted. Keep hard bounds and path sanitisation.
- Do not add DNS lookups, telemetry, upload, URL fetching, HTML execution or automatic attachment actions.
- Run `cargo fmt --all`, `cargo test --locked`, and `cargo clippy --locked --all-targets -- -D warnings` for Rust changes.
- Add regression tests for each parser/formatter change, especially malformed input, CRLF, folded fields, nested MIME, body separation and byte/hash preservation.
- Keep formatter logic syntax-aware. Do not split arbitrary values on semicolons or change token order, delimiters, boundaries or transfer payloads.
- British English in docs. Version and changelog metadata must stay aligned.
- Preserve `docs/WORKSPACE_INTEGRATION.md` and `docs/PRODUCTION_RUNTIME.md` as the source of truth for editor launch, runtime discovery, process ownership, session security and packaging. Never expose a path-reading API to the browser, register opened files automatically, or pass unsaved editor contents as original evidence.

# Email Forensics shared engine

Offline Rust email-forensics core, Axum local HTTP API and companion Zed LSP. The core owns parsing, structured header presentation, MIME attachment metadata, SHA-256 provenance and evidence references; the server exposes those results to the Angular investigation workspace without duplicating parsing logic.

The core supports UTF-8 EML-style messages, conservative multi-message MBOX, EMLX length-prefixed messages, nested multipart headers and embedded `message/rfc822` messages. Binary Outlook MSG/PST/OST/mailbox containers are not parsed. Encoded attachments can be examined without changing the raw message; API extraction returns a browser-mediated download, while LSP filesystem extraction is explicit and currently enabled only on Unix with directory-relative no-follow creation. It is never automatic or a user-facing CLI.

## Build and test

Rust 1.85 or newer is required (edition 2024). Dependencies are pinned in `Cargo.lock`.

The local API contract and development/test instructions are documented in [docs/HTTP_API.md](docs/HTTP_API.md). The production-style direct runtime, packaged sibling frontend assets and launcher contract are in [docs/PRODUCTION_RUNTIME.md](docs/PRODUCTION_RUNTIME.md). The application threat model and tested controls are in [docs/SECURITY.md](docs/SECURITY.md). The workspace test suite includes Axum functional and security integration tests using the real core. The Zed contextual **Open Email Forensics Workspace** action and its evidence-registration boundary are documented in `../zed-email-forensics/docs/WORKSPACE_INTEGRATION.md`.

```sh
cargo test --locked
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo build --locked --release --bin email-forensics-lsp
```

To package the graphical application for local production-style verification, build the Angular production assets first and run `scripts/package-runtime.sh /path/to/fresh/output`. This creates an executable plus a sibling `ui/` directory; end users do not need Rust or Node toolchains.

The engine is a library; `email-forensics-lsp` is an internal editor protocol process, not a user CLI. See [structured presentation](docs/STRUCTURED_HEADER_PRESENTATION.md), [language server](docs/LANGUAGE_SERVER.md), and [security](SECURITY.md).

## Safety model

Parsing and hashing happen locally with no telemetry, DNS, reputation lookups, uploads, URL fetching, HTML execution or automatic source changes. Limits prevent unbounded input and attachment decoding. The editor remains a general-purpose application, not a forensic write blocker; examine hashed working copies.

MIT licensed. Synthetic fixtures only; the repository does not ship real case evidence.

# Email Forensics shared engine

Offline Rust email-forensics core and Axum local HTTP API, consumed by the shared Angular workspace and VS Code-compatible extension. The core owns parsing, structured header presentation, MIME attachment metadata, original-byte SHA-256 and supplementary MD5 hashes, and evidence references; the server exposes those results to the Angular investigation workspace without duplicating parsing logic. SHA-256 is the primary integrity hash; MD5 is for legacy compatibility only.

The core supports UTF-8 EML-style messages, conservative multi-message MBOX, EMLX length-prefixed messages, nested multipart headers and embedded `message/rfc822` messages. Binary Outlook MSG/PST/OST/mailbox containers are not parsed. Encoded attachments can be examined without changing the raw message; the authenticated API returns attachment bytes for an explicit browser-mediated download; the service does not write evidence-derived files to arbitrary paths. The typed analysis registry includes scoped identity and reported SPF/DKIM/DMARC/ARC observations. These are not independently verified authentication results; see [TASK 004B](docs/task-004b/README.md) for supported grammar, rules and limits.

## Build and test

Rust 1.85 or newer is required (edition 2024). Dependencies are pinned in `Cargo.lock`.

The local API contract and development/test instructions are documented in [docs/HTTP_API.md](docs/HTTP_API.md). The production-style direct runtime, packaged sibling frontend assets and launcher contract are in [docs/PRODUCTION_RUNTIME.md](docs/PRODUCTION_RUNTIME.md). The application threat model and tested controls are in [docs/SECURITY.md](docs/SECURITY.md). The workspace test suite includes Axum functional and security integration tests using the real core. The VS Code extension host and its protected evidence-registration boundary are documented in the companion extension architecture.

```sh
cargo test --locked
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo build --locked --release -p email-forensics-server
```

To package the graphical application for local production-style verification, build the Angular production assets first and run `scripts/package-runtime.sh /path/to/fresh/output`. This creates an executable plus a sibling `ui/` directory; end users do not need Rust or Node toolchains.

The Rust workspace contains the editor-independent core and local Axum service. See [structured presentation](docs/STRUCTURED_HEADER_PRESENTATION.md), [production runtime](docs/PRODUCTION_RUNTIME.md), and [security](SECURITY.md).

## Safety model

Parsing and hashing happen locally with no telemetry, DNS, reputation lookups, uploads, URL fetching, HTML execution or automatic source changes. Limits prevent unbounded input and attachment decoding. The editor remains a general-purpose application, not a forensic write blocker; examine hashed working copies.

MIT licensed. Synthetic fixtures only; the repository does not ship real case evidence.

## Evidence format and routing API notes

The server detects supported Internet message, Apple Mail EMLX and MBOX formats. Outlook MSG/PST/OST and MHT/MHTML are recognised as unsupported and are rejected with a clear response rather than parsed as ordinary text. The `/routing` resource exposes conservative per-`Received` observations with original evidence references. Header order remains authoritative; all endpoints and timestamps are unverified message claims. See `docs/HTTP_API.md` and `docs/SECURITY.md`.

The current routing and temporal contract, including endpoint-specific From/By IP vectors, occurrence ordering, time comparability and reported intervals, is documented in `docs/HTTP_API.md` and [TASK 004C](docs/task-004c/README.md). These are reported evidence observations, not verified route events or network latency.

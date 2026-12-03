# 02 — Existing architecture audit

## Observed data flow

```mermaid
flowchart LR
  A[Selected original bytes] --> B[Axum import or editor registration]
  B --> C[Investigation examine]
  C --> D[format_email parser and structured derivative]
  D --> E[EvidenceIndex original-byte references]
  C --> F[Metadata, headers, MIME parts, attachments]
  F --> G[Investigation analyse]
  F --> H[Investigation routing]
  G --> I[Axum JSON API]
  H --> I
  E --> I
  I --> J[Shared Angular workspace]
  I --> K[VS Code typed Webview bridge]
  K --> J
  L[Zed adapter] --> M[email-forensics-lsp]
  M --> B
```

## Component inventory

| Component | Responsibility and interface | Inputs / outputs | Limits, tests and limitations |
|---|---|---|---|
| crates/core/src/lib.rs | Byte parser, structured derivative, MIME walk, attachment decode, content framing detection; format_email, detect_evidence_format, hash and formatting helpers | UTF-8 bytes -> FormattedEmail | 64 MiB core limit; 1 MiB header block; 4096 headers/parts; depth 12; boundary 70 bytes; attachment 16 MiB each/64 MiB cumulative; tests/formatting.rs and core integration tests |
| crates/core/src/investigation.rs | Investigation::examine, analyse, routing; models HeaderField, Metadata, Finding, RoutingHop | Source plus caller IDs/name -> immutable bytes and derived read models | Current finding logic is inline; routing uses regex; no typed rule registry or priority/confidence |
| crates/core/src/evidence.rs | EvidenceIndex, occurrence/context, exact/logical source references and resolution | Parser ranges -> deterministic IDs and exact source slices | Original end-exclusive bytes; optional structured range; payload references cover encoded source; logical refs have no exact range |
| crates/email-forensics-server/src/lib.rs | Axum router, sessions, authorization and security middleware | Local HTTP -> session-scoped Arc<Investigation> | Four-hour sessions, max four sessions, per-session eight items/8 MiB, two concurrent import/analysis permits; API/security tests |
| crates/email-forensics-server/src/api.rs | Session, evidence import/list/metadata/source/structured/views, attachments, analysis, resolution, editor registration | Bounded bytes and session capability -> JSON/binary | 4 MiB API import, timeout, filename/extension gate, worker permit; API v1 |
| crates/email-forensics-server/src/assets.rs and main.rs | Production SPA host and executable startup | Packaged assets/config -> loopback service | Direct compiled runtime; runtime smoke test |
| root src/main.rs | stdio LSP, document features, launch code action and commands | LSP requests -> hover/actions/runtime launch | 14 unit tests in current workspace; protocol automation is not installed-editor GUI acceptance |
| email-forensics-ui/src/app/services/forensic-api.service.ts | Browser HTTP transport and typed VS Code host message transport | API operations -> promises | Host adapter; no forensic conclusion should be implemented here |
| UI app.component.ts and header-format.ts | Workspace state, decoded body display, header display formatting | API records/source bytes -> display models | Body decoding and a presentation parser currently live in Angular, partly duplicating core formatting logic |
| UI local-message.ts | Convert Unicode scalar source columns and structured bytes to CodeMirror UTF-16 positions | Evidence reference and source -> editor positions | Tests cover Unicode, CRLF and structured mapping fallback; no precise decoded-body source mapping |
| vscode-email-forensics/src | Custom editor, extension runtime, Webview bridge and explicit evidence registration | Explicit document -> packaged service and editor view | Strict TypeScript and host tests; current package GUI still unverified |
| Zed repository + tree-sitter-email | Zed native syntax grammar/query and launch adapter | Grammar source/query and LSP action | Grammar/protocol tests; current installed GUI not verified |

## API and findings observations

The API exposes health/version, session exchange, original evidence registration/list/metadata/source, structured headers, headers/relevant/authentication/routing/MIME/attachments/artefacts, attachment metadata/export, analysis and evidence-reference resolution. Editor byte registration is a separate process-capability route. Full contract is in ../HTTP_API.md.

format_email leaves source immutable and builds a formatted derivative. Investigation::analyse directly evaluates observations, not registered rule objects. Parser diagnostics are converted into Finding with category Structure; analytical findings use categories Authentication and Sender Identity. The serialized finding is only {title, detail, category, refs}. It lacks stable rule ID, rule version, priority, confidence, status, alternatives and recommendation objects.

RoutingHop provides occurrence, raw value, From/By, endpoint-specific explicitly reported IP fields, protocol, queue ID, recipient, final-semicolon timestamp string and header reference. It does not parse dates to UTC, infer continuity, verify endpoint identities, or calculate network latency.

Body decoding is implemented in Angular over original bytes and parser-reported MIME ranges. It is a presentation feature, not Rust artefact extraction. Header display formatting also has client logic; parity should be tested against core structured output.

## Error and resource behavior

Core rejects input above its cap, invalid UTF-8 and some framing/part-limit conditions. API applies a smaller 4 MiB limit, rejects empty/NUL/excess-newline inputs, gates unsupported extensions and returns generic 422 for failed inspection. Some malformed fields are skipped without a parser warning. Attachment decode failures or size caps can omit a decoded attachment instead of returning a typed failure reason.

## Forensic domain audit

| Domain | Actual implementation | Unsupported or unverified |
|---|---|---|
| Headers | Generic colon parser accepts printable ASCII names, groups continuation lines, preserves repeated order and builds whole-occurrence source spans. Name comparisons in helper predicates are case-insensitive. Header value is unfolded into one space between physical lines; raw bytes retained for formatter. Structured formatting is limited to named headers and cautious semicolon syntax. | No RFC2047 display-name/subject decoding in Rust parser; no complete RFC2231 continuation/charset decoding; malformed non-field lines may be ignored; no typed per-header parse errors. Custom X/unknown fields are retained but not semantically interpreted. |
| Identity | Metadata copies first From/To/Subject/Date in first message. Analysis extracts ASCII domain for exactly one From and Reply-To, emitting a discrepancy if they differ. | No Sender/Return-Path/recipient relationship analysis; no display-name impersonation, multiple mailbox parsing, IDNA/punycode relationship or third-party validation. Syntax discrepancy is not impersonation proof. |
| Authentication | Auth headers are selected for display. Analysis checks Authentication-Results, Authentication-Results-Original and Received-SPF and scans semicolon clauses for spf/dkim/dmarc=fail. DKIM/ARC signature values are formatted, not verified. | No independent SPF DNS evaluation, DKIM signature crypto/key retrieval, DMARC alignment evaluation or ARC chain verification. No full auth grammar, service extraction, pass/softfail/neutral/none/permerror/policy rule matrix, or conflict model. Header observations are untrusted claims. |
| Routing | Received headers in original order become RoutingHop. Regex extracts from/by tokens and optional parenthetical endpoint comments; valid IP parsed per endpoint; separate protocol/ID/for regex; timestamp is text after last semicolon. | No route continuity validation, host identity verification, IP inference, DNS, TLS semantics or structured timestamp parsing. Regex can misparse comments/quoted material; each value has whole-header ref only. Earliest reported hop is not verified origin. |
| Temporal | Date header and Received timestamp strings are retained as ordinary header values/raw timestamp. UI may normalize for display. | Rust has no time crate or parser, no timestamp validity state, UTC offset model, message-Date comparisons or temporal rule. UI formatting does not establish event time or latency. |
| Body | MIME walk retains part byte ranges; Angular identifies text/plain/text/html and decodes Base64/QP and charset for Message display. HTML is inert source. | No Rust decoded-body object, artefact extraction or decoder provenance map. No extracted URLs, addresses, payment instructions, urgency or other linguistic observations. Text indicators cannot alone establish intent. |
| URLs/domains | No engine URL/domain parser or resolver. Native/editor syntax highlighting and UI IP styling are presentation behavior only. | No URL components, visible text/destination comparison, IDN normalization, repeated body occurrence extraction or external lookup. No automatic URL visit/DNS/reputation. |
| Attachments | Content-Disposition filename or Content-Type name; transfer encoding decode; decoded size and SHA-256; explicit secure export. | No file signature/type detection, malware scan, archive traversal analysis, comprehensive RFC2231 name decode or explicit decode failure model. No attachment execution. |
| MIME | Recursive parser tracks part start/end/body_start/parent/message/media/boundary; declared-boundary line matching is scoped; supported encoded attachments are decoded under bounds. | No complete MIME standard implementation; no cryptographic multipart/signed verification, decrypt, HTML rendering or robust encoded embedded-message parsing. Missing/malformed structures are some but not exhaustive diagnostics. |
| Source refs | Header occurrences and payloads get exact original-byte ranges; MIME parts have original structural offsets; delimiter has exact token ranges; structured header maps are optional; UTF-16 conversion is Angular-side. | Decoded body/attachment output token refs do not map byte-for-byte to original. Header-derived artefacts generally point to whole header, not exact token. No MBOX per-message independent digest. |
| API/UI | Rust supplies metadata, headers, parts, route observations, attachment facts, refs and findings. Angular provides Metadata, Message, Headers, Auth, Route, MIME, Attachments, Indicators and Analysis. Browser/editor adapters use same UI. | API does not expose parser diagnostics as a separate model or body artefact observations. UI body decoding and header display formatting duplicate transformation logic. Current GUI build verification is incomplete for installed hosts; see document 01. |

## Methodology stage mapping

Identification is limited to file-name/content candidate handling. Collection is external; the application accepts bytes explicitly selected by a user/editor. Preservation includes in-memory original bytes and hashes after registration, not write blocking or durable custody. Examination is supported for bounded messages/MIME/header/attachment views. Analysis is limited to current heuristic observations. Presentation includes Angular workspace, API findings and editor views. Chain of custody is not implemented as a lifecycle record. These capabilities do not establish full forensic acquisition, formal standards compliance or legal admissibility.

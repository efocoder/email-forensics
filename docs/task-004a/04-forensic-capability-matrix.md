# 04 — Forensic capability matrix

Statuses apply only to the capability scope stated. Supporting tests are inventoried in document 09; priority follows document 10.

| ID | Category / capability | Status | Source and rule IDs | Existing tests | Limitation and next work |
|---|---|---|---|---|---|
| CAP-001 | Evidence import and in-memory registration | Implemented and verified | server api.rs | API size/name/session tests | No acquisition/custody record; 004F, High |
| CAP-002 | Original-byte SHA-256 | Implemented and verified | core sha256_hex, Metadata | hash/API/runtime tests | recorded at import, no re-verification; 004F, High |
| CAP-003 | Original-byte supplementary MD5 | Implemented and verified | core md5_hex, Metadata | standard vectors, API/browser/package tests | never substitute for SHA-256; separate container/message scopes absent; 004F, Medium |
| CAP-004 | Internet-message-like UTF-8 parsing | Partially implemented | core format_email | formatting/API fixtures | hand parser and permissive format fallback; 004H, High |
| CAP-005 | EMLX framing | Partially implemented | emlx_bounds | evidence format test | variants/plist/footer unclear; 004H, Medium |
| CAP-006 | MBOX framing and message selection | Partially implemented | mbox_ranges | formatter, format, UI tests | strict subset and escaping gaps; 004H, High |
| CAP-007 | MSG/PST/OST/MHTML | Recognised but unsupported | API filename gate | unsupported-import test | no parser; MSG 004G, other formats future, High |
| CAP-008 | Header order, folding and repeats | Partially implemented | parse_headers, collect_fields | formatting/API tests | invalid lines can be skipped; simple unfold normalization; 004B/004H, High |
| CAP-009 | From vs Reply-To domain mismatch | Implemented but partially verified | Investigation::analyse, mailbox_domain; no stable ID | API test confirms one fixture finding | exactly one of each and simplified mailbox/domain grammar; 004B, High |
| CAP-010 | Broader sender/display-name/envelope identity | Not implemented | Header fields only | no dedicated test | no relationships, IDN/punycode or display-name analysis; 004B, High |
| CAP-011 | Reported authentication fail | Implemented but partially verified | Investigation::analyse; no stable ID | API fixture checks finding | semicolon scan, only fail for SPF/DKIM/DMARC, no ARC or structured states; 004B, High |
| CAP-012 | Independent SPF/DKIM/DMARC/ARC verification | Not implemented | no verifier/DNS implementation | none | no cryptographic or DNS verification; no external check in audit |
| CAP-013 | Received extraction and route presentation | Partially implemented | Investigation::routing | core routing tests, UI E2E | regex field extraction; no continuity verification or parsed TLS/time; 004C, High |
| CAP-014 | Temporal normalization/anomaly rules | Partially implemented | raw Date and Received values | basic routing timestamp fixture only | no UTC normalization, Date comparison or temporal finding in Rust; 004C, High |
| CAP-015 | Decoded body display | Partially implemented | Angular app.component.ts body helpers | Angular/E2E tests | client-side decoder, no core artefact extraction or precise decoded map; 004D, High |
| CAP-016 | Body/HTML URL/domain artefacts | Not implemented in core | no Rust body extractor | no core tests | no resolved occurrences/provenance; 004D, High |
| CAP-017 | Attachment transfer decode and SHA-256 | Implemented but partially verified | collect_attachment | formatter/API/runtime tests | no file signature/type detector; some failed/oversized decode omitted; 004E, High |
| CAP-018 | Attachment malware detection | Not implemented | none | none | no scanner; attachments are not executed |
| CAP-019 | Nested MIME and delimiter scope | Partially implemented | format_multipart, MimePart | synthetic nested/boundary tests | bounded conservative parser; coverage incomplete; 004E, High |
| CAP-020 | Header/part/payload source references | Implemented and verified within parse scope | EvidenceIndex::from_report | Unicode/CRLF/API/E2E | header/payload often broad ranges, not token-level; 004H, High |
| CAP-021 | Decoded body source mapping | Not implemented | no core mapping model | none | decoded offsets cannot be represented as original byte offsets; 004D, High |
| CAP-022 | Stable finding identity, states and explanation fields | Not implemented | Finding has title/detail/category/refs | API findings test | common model prerequisite; 004F before expanded rules, Critical |
| CAP-023 | Local session/CSP/origin controls | Implemented and verified in tested scope | server middleware, API, assets | security tests/E2E/package smoke | no penetration test; same-user host trust remains, High |
| CAP-024 | Current installed-editor integration | Implemented but partially verified | VS Code extension and Zed LSP | extension and protocol tests; earlier VSCodium GUI | current build/editor GUI and parity gates open; release blocker |

Machine-readable counterpart: forensic-capability-matrix.json.

# 10 — Prioritised forensic capability gap analysis

Priority: Critical blocks trustworthy rule expansion/model semantics; High is needed before professional single-email analysis; Medium is bounded completeness; Low is deferred scope.

| ID / type | Current vs expected behavior and forensic significance | Priority | Resolution / target | Acceptance |
|---|---|---|---|---|
| GAP-001 Finding explanation limitation | Finding lacks stable rule ID/version, evaluation state, separate observation/interpretation/alternatives, confidence, priority and recommendations. Scaling rules risks unreviewable assertions. | Critical | Minimal common typed result model, 004F prerequisite to 004B–E | API contract and all evaluation states/reference tests |
| GAP-002 Forensic correctness | Authentication uses a simple semicolon scan and only fail; no robust result clause model. | High | Contextual, occurrence-aware parser; reported claims only, 004B | all outcomes, malformed/ordinary-text negative cases, multiple services |
| GAP-003 Missing analysis | Only exact-one From/Reply-To ASCII domain mismatch. | High | identity occurrence model and qualified discrepancy rules, 004B | multiple, quoted, mailing-list/third-party, IDN and alternative cases |
| GAP-004 Parser limitation | Received extraction is regex-based; no supported continuity model. | High | raw-preserving clause parser with field spans/uncertainty, 004C | malformed/repeated/IPv6/missing/discontinuous samples |
| GAP-005 Missing temporal analysis | Date/Received values remain raw; no Rust UTC normalization or temporal findings. | High | original value, offset, UTC/error model and bounded comparisons, 004C | zones, negative/missing/invalid intervals; no latency claim |
| GAP-006 Provenance concern | Angular performs body decoding; Rust has no first-class body model. | High | bounded Rust body extraction and encoded/logical provenance, 004D | QP/base64/charset/multipart/error and reference tests |
| GAP-007 Extraction limitation | No Rust URL/domain/email/IP body occurrence extractor. | High | offline occurrence-preserving extraction; 004D | plain/HTML, entities, IDN, IPv4/6, repeated refs; no fetch |
| GAP-008 Parser limitation | Failed/capped attachment decodes may disappear; no file signature detection; RFC2231 is incomplete. | High | explicit decode states, type detection and parameters; 004E | malformed/oversized/nested/filename/type fixtures |
| GAP-009 Integrity/provenance concern | MBOX framing recognizes a strict subset and may be ambiguous. | High | define variants and test byte-accurate ranges; 004H | mbox variants, separator-like body and offsets |
| GAP-010 Evidence integrity concern | Hashes are calculated/recorded but not later recalculated/compared. | High | explicit hash scope/status and safe verification design; 004F | calculated/verified/mismatch state tests |
| GAP-011 Format limitation | Valid UTF-8 fallback can be labeled InternetMessage without a distinct ambiguous status. | High | candidate/ambiguous/unsupported detection response; 004H | content vs suffix matrix |
| GAP-012 Provenance concern | Header refs cover occurrence, not token; decoded body offsets absent. | High | reference precision contract and transformations; 004D/004F | Unicode/CRLF/nested/decoded cases |
| GAP-013 API limitation | Parse diagnostics and analysis findings share Finding model. | High | separate collections/types; 004F | API and UI distinction tests |
| GAP-014 Parser limitation | MSG selector exists but API rejects; no binary MSG parser. | High | choose parser only after license/security/resource review; 004G | actual synthetic binary MSG, exact source and attachments |
| GAP-015 Provenance concern | No acquisition metadata, durable custody, import timestamp or write-blocking. | High | define scope; later case/provenance layer | no unsupported acquisition claims |
| GAP-016 Integration acceptance | Current latest VSIX/Zed installed GUI not verified although browser/protocol tests pass. | High release blocker | manual/current package editor matrix | genuine screenshots, source hash and navigation |
| GAP-017 Security/test limitation | No parser fuzz campaign evidenced. | High | bounded fuzz/property harness; 004H | reproducible corpus, resource bounds |
| GAP-018 Security | Cached DB scan after MD5 dependency: 81 crates, zero advisories/warnings in 2026-12-01 snapshot; no DB refresh on audit date and crates.io index lock warning. | High release blocker | fresh cargo-audit/equivalent and npm scan before release | database date, dependency count, findings/remediation |
| GAP-019 Test limitation | Two analytic rules lack broad legitimate alternatives/negative tests. | High | ground-truth synthetic suite; 004B/004F | positive, negative, boundary and refs |
| GAP-020 Architecture | No general occurrence-preserving artifact model/deduplication policy. | Medium | extraction records scoped to evidence/message/part; 004D | repeated values retain independent refs |
| GAP-021 Architecture | Hand parser lacks documented differential conformance corpus. | Medium | evaluate parser options against source mapping constraints; 004H | decision record and comparative corpus |
| GAP-022 Deferred capability | Persistent case, investigator assessment/tasks absent. | Low for single email | Later case-management work; no implementation in 004A | explicit defer |

Critical: GAP-001. High: GAP-002–019; GAP-016 and GAP-018 are progression/release gates. Medium: 020–021. Low/deferred: 022.

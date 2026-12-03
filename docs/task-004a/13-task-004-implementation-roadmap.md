# 13 — TASK 004 implementation roadmap

## Dependency order

Implement a minimal 004F common result contract first, then 004B and 004C; proceed with 004D and 004E, consolidate 004F, evaluate 004G, then complete 004H. Do not scale rules before their states/provenance semantics exist.

### Minimal 004F prerequisite

Separate ParserDiagnostic and RuleEvaluation types; stable IDs/versions; explicit states; evidence/message scope; source-reference precision; observation/interpretation separation. Adapt current behaviors without needlessly breaking titles/API. No case management.

### TASK 004B — Identity and authentication

Parse repeated From/Sender/To/Cc/Bcc/Reply-To/Return-Path and auth headers into raw-preserving typed occurrences. Report service, method, outcome, identity/property and source span. Analyze discrepancies with alternatives. No external SPF/DNS/DKIM verification.

Acceptance: multiple/malformed/quoted identities, mailing-list and third-party legitimate cases, IDN, every auth result, conflicting services, ordinary body words, source ranges.

### TASK 004C — Routing and temporal

Replace/augment Received regex with a conservative scanner; preserve raw order and per-clause references. Parse endpoint IP/protocol/queue/recipient/TLS claim and timestamp with original offset, UTC and parse state. Compare timestamps without calling differences latency. Preserve gaps; no DNS or inferred joins.

Acceptance: IPv4/IPv6 attribution, comments, malformed/repeated hops, private IPs, discontinuity, timezone, negative/missing/invalid values, exact refs.

### TASK 004D — Body, URL and domain

Bounded trusted Rust body model/decoding with encoded source and logical decoded provenance. Extract repeated URLs/email/IP/domains from plain text and inert HTML; consider visible text vs link destination using a safe parser. Offline only; indicators are observations, not intent.

Acceptance: QP/base64/charsets, multipart, HTML entities, IDN, IPv4/6, misleading userinfo, malformed/repeated URLs, source precision; no network.

### TASK 004E — Attachment and MIME

Explicit decode states, RFC2231 names and bounded file signature identification; compare reported/detected type with qualified observation. Extend nested/embedded structures with refs. No execution or malware-scanning claim.

Acceptance: mismatches, malformed/oversized payload, filename traversal/unicode/double extension, nested message, invalid encodings, signed/encrypted multipart and boundaries.

### TASK 004F — Explainable findings/recommendations

Complete typed model, states, qualitative priority/confidence rationale, alternatives, limitations, recommendations and separate investigator assessment. Convert prior rules while maintaining stable IDs; schema and deterministic aggregation tests.

### TASK 004G — Outlook MSG

Evaluate parser maintenance, license, binary fidelity, resource bounds, embedded attachments/messages and source provenance using synthetic binary OLE MSG. Converted EML is not MSG support. PST/OST remain separate unsupported scope.

### TASK 004H — Single-email acceptance

Cross-format synthetic corpus, positive/negative rule ground truth, malformed inputs, refs, security, source hash, browser/runtime and current installed-editor GUI workflows. Add bounded fuzz regression and fresh dependency scan.

Each stage documents fixtures/hashes, positive and negative evaluations, evidence precision, API changes, exact commands and limitations. No public release without separate authorization.

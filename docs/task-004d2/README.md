# TASK 004D.2 — URL, domain and HTML examination

This increment extends the TASK 004D.1 Rust content examiner with HTML5 tokenization, static URL/resource/form extraction, observed-base relative resolution, PSL-based registrable-domain grouping, and EF-0010. It is deliberately a partial continuation of TASK 004D; it does not complete D.3 or D.4.

## Status

Implemented in the Rust core and exposed through analysis contract v1. Parsing is offline and bounded. No browser engine, scripts, forms, URLs, or remote resources are executed or contacted. Angular presents backend observations in the existing Indicators view; it does not perform forensic interpretation.

This increment does **not** complete original TASK 004D. D.3 contextual financial/credential/social-engineering work and D.4 decoded-content provenance and full acceptance remain outstanding. Installed editor GUI and fresh dependency advisory gates also remain environment-dependent.

## Documents

- [HTML parser assessment](01-html-parser-assessment.md)
- [URL model](02-url-examination-model.md)
- [Relative URL resolution](03-relative-url-resolution.md)
- [Domain reference and comparison](04-domain-reference-and-comparison.md)
- [Forms and resources](05-html-form-resource-observations.md)
- [Operational rules](06-operational-rule-catalogue.md)
- [Provenance and limitations](07-provenance-and-limitations.md)
- [Verification](08-verification-report.md)
- [Completion and original acceptance mapping](09-completion-report.md)
- [Current executable catalogue](operational-rule-catalogue.json)

## Scope boundaries

Financial, credential-request and contextual social-engineering analysis is deferred to TASK 004D.3. Precise decoded body/HTML source mapping and comprehensive original TASK 004D acceptance are deferred to TASK 004D.4. Do not infer maliciousness, common ownership, resource equivalence, or verified URL behaviour from these observations.

# TASK 004C — Routing and temporal analysis

This directory documents the implementation and verification of bounded, offline mail-routing and timestamp examination. Rust is authoritative for parsing and analysis; the Angular workspace displays those results. All trace values remain reported evidence, not independently verified network events.

## Documents

- [Baseline](01-routing-temporal-baseline.md)
- [Routing model](02-routing-examination-model.md)
- [Endpoint and IP attribution](03-endpoint-ip-attribution.md)
- [Temporal model](04-temporal-examination-model.md)
- [Relationship semantics](05-routing-temporal-relationship-semantics.md)
- [Rule catalogue](06-rule-implementation-catalogue.md)
- [Evidence provenance](07-evidence-provenance.md)
- [Limitations](08-false-positive-limitations.md)
- [API and UI integration](09-analysis-api-ui-integration.md)
- [Verification](10-verification-report.md)
- [Completion](11-completion-report.md)

The executable catalogue is [operational-rule-catalogue.json](operational-rule-catalogue.json); tests compare it against the compiled registry. Historical TASK 004A–004B records remain unchanged.

## Status

The implementation provides bounded Received parsing, conservative timestamp parsing, source-linked observations, derived adjacent-hop intervals, and three analytic rules. It does not verify server identity, authenticate trace headers, or perform external enrichment. Installed-editor acceptance and current dependency advisory checks remain separate release gates.

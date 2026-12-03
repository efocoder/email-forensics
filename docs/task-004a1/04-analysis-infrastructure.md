# 04 — Analysis infrastructure

Implemented in `crates/core/src/analysis.rs`. The Rust core builds a read-only `AnalysisContext` per parsed message scope from the evidence metadata and that message's header occurrences. It does not copy full evidence payloads. MBOX messages are evaluated separately using existing message identifiers.

The compiled `ForensicRule` implementations are registered explicitly in deterministic EF identifier order. `RuleRegistry::try_new` rejects duplicate IDs. Each rule evaluation is recorded for every message scope with one of `triggered`, `not_triggered`, `not_applicable`, `insufficient_evidence` or `evaluation_error`. A triggered state without a finding is converted to an evaluation error. Finding identity is deterministic from rule/version, evidence and supporting source-reference IDs. Results sort by evidence, message, category, source offset, rule and finding ID.

Structural observations and parser diagnostics remain separate from analytic findings. All ten legacy parser observation codes have explicit classifications. Diagnostic source references now resolve by artefact ID and carry their containing message/MIME context.

Limitations: the initial context exposes metadata and headers only, and the compiled registry contains exactly the two migrated rules. No plugin runtime, persistence, cross-message correlation, independent authentication verification or external enrichment is provided.

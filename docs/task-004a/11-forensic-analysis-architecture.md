# 11 — Proposed forensic analysis architecture

## Preserve and extend

Retain immutable original-byte storage per session, current bounded parser/MIME walk, EvidenceIndex exact references, Axum authentication/runtime and shared Angular/editor adapters. Extend rather than replace.

Correct before expanding rule count: separate parser diagnostics from findings; define explicit format-detection outcomes; establish reference precision; move authoritative decoded body extraction to Rust or keep it explicitly presentation-only; add typed rule/finding states.

## Proposed pipeline

~~~mermaid
flowchart TD
  A[Explicit evidence bytes] --> B[Registration and original hashes]
  B --> C[Format detection with candidate/ambiguous states]
  C --> D[Bounded parsing with source spans]
  D --> E[Normalized message and MIME graph]
  D --> F[Parser diagnostics]
  E --> G[Occurrence-preserving artefacts]
  G --> H[Evidence reference resolver]
  E --> I[AnalysisContext scoped to evidence/message]
  I --> J[Independent deterministic rules]
  J --> K[Explicit RuleEvaluation state]
  K --> L[Finding with provenance and limitations]
  L --> M[Deterministic aggregation preserving refs]
  M --> N[API]
  N --> O[Angular/editor adapters]
  O --> P[Investigator assessment in later case layer]
~~~

## Boundaries and contracts

1. Registration preserves bytes/hashes and only explicit supplied provenance; it does not claim acquisition.
2. Detection returns supported/candidate/ambiguous/unsupported, not extension-based certainty.
3. Parser fields retain raw occurrence and source span. Parser diagnostics are not analytic findings.
4. Artefacts preserve original and optional normalized value plus evidence/message/MIME/source scope.
5. AnalysisContext is a read-only borrowed view of one message/evidence item with headers, MIME tree, body decoder result, artefacts, parser diagnostics and reference resolver. It does not cross sessions.
6. Rules are statically compiled Rust code with metadata, bounded inputs, deterministic independent evaluation. No dynamic plugins or scripts.
7. States: triggered, not-triggered, not-applicable, insufficient-evidence, error. Missing data is not negative.
8. Findings aggregate only when rule/version/scope semantics match and retain all occurrences. Same-source derivations are not corroboration.
9. Recommendations are linked suggestions, not tasks or conclusions.
10. API is versioned; Angular formats and presents but does not create forensic interpretations.

Future case graphs can use stable evidence/message/MIME IDs for correlation, corroboration, timeline, hypotheses and reports. Do not add persistent database or multi-email aggregation to current single-email engine.

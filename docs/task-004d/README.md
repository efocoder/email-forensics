# TASK 004D — Message content, URL and domain analysis

## Status

Implemented as a bounded first increment. The Rust engine extracts supported decoded text and static HTML observations, the API returns the typed results, Angular presents URL/content observations, and EF-0009 reports one narrowly defined hyperlink host discrepancy. This is not comprehensive phishing or social-engineering analysis and does not meet every broad candidate capability in the task prompt.

## Documents

1. [Content baseline](01-content-analysis-baseline.md)
2. [Message content model](02-message-content-examination-model.md)
3. [URL extraction and parsing](03-url-extraction-and-parsing.md)
4. [Domain semantics](04-domain-comparison-semantics.md)
5. [HTML, resources and forms](05-html-resource-and-form-examination.md)
6. [Text observations](06-textual-and-financial-observations.md)
7. [Rule catalogue](07-rule-implementation-catalogue.md)
8. [Decoded content provenance](08-decoded-content-provenance.md)
9. [False-positive and language limits](09-false-positive-and-language-limitations.md)
10. [API and UI integration](10-analysis-api-ui-integration.md)
11. [Verification](11-verification-report.md)
12. [Completion report](12-completion-report.md)

Machine-readable registry snapshot: [operational-rule-catalogue.json](operational-rule-catalogue.json). The Rust executable registry and its parity test remain authoritative.

## Key boundary

All observations derive from supplied evidence, locally. HTML is never executed or rendered. No URL, remote resource, form, DNS name, or reputation endpoint is contacted. Automated findings are observations with qualified interpretations, not investigator conclusions.

## Not implemented

There is no full HTML5 DOM/CSS computation, exact decoded body source map, robust visible-text extraction, broad address/domain artefact extraction, public-suffix data, URL reputation, payment/invoice/account parser, contextual credential-request classifier, language-aware semantics, or comprehensive BEC/phishing rule set. Text matches are only descriptive patterns. See the linked limitations documents.

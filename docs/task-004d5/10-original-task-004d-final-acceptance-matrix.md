# Original TASK 004D final acceptance matrix

All 39 original criteria are retained. D.4: 21 implemented/verified, 11 partially implemented, 6 partially verified, 1 unverified. D.5: 30 implemented/verified and 9 partially implemented; zero partially verified or unverified.

| ID | Original requirement | D.4 | D.5 | Source | Verification / remaining limitation |
|---:|---|---|---|---|---|
| 1 | Supported decoded bodies are examined accurately | Partially implemented | Partially implemented | content_analysis.rs | provenance_mapping_tests::*, tests::decodes_plain_text_and_extracts_urls_offline; Original-byte mappings remain incomplete for non-UTF-8 charset conversion, HTML-derived content, and malformed/unsupported transformations. |
| 2 | HTML examination never executes content | Implemented and verified | Implemented and verified | content_analysis.rs; html_examination.rs | ;  |
| 3 | Examination initiates no external requests | Partially verified | Implemented and verified | AGENTS.md; packaged runtime tests | tests/e2e/packaged-runtime.mjs:no external page requests;  |
| 4 | Body artefacts preserve message and MIME scope | Implemented and verified | Implemented and verified | content_analysis.rs; investigation.rs | ;  |
| 5 | URLs are extracted from supported text/HTML contexts | Partially implemented | Partially implemented | content_analysis.rs; html_examination.rs | tests::extracts_static_html_links_forms_resources_and_never_runs_content, tests::decodes_plain_text_and_extracts_urls_offline; Plain-text URL occurrences are exact. HTML source attributes and some resource extraction/provenance cases lack exact location association. |
| 6 | URL structural components are parsed accurately | Partially implemented | Partially implemented | content_analysis.rs | URL parser tests in content_analysis::tests; Parsed URL component values are available, but component-level source spans are not retained for every representation. |
| 7 | Original and normalised URL representations remain distinct | Implemented and verified | Implemented and verified | content_analysis.rs | ;  |
| 8 | Relative URLs resolve only with observed base context | Implemented and verified | Implemented and verified | content_analysis.rs | ;  |
| 9 | Displayed hyperlink and target remain distinct | Partially implemented | Partially implemented | content_analysis.rs; analysis.rs | EF-0009 tests, html_examination tests; EF-0009 retains displayed-text and href evidence separately, but exact HTML element/text/attribute spans are unavailable. |
| 10 | Meaningful hyperlink discrepancies are identified | Implemented and verified | Implemented and verified | analysis.rs EF-0009 | ;  |
| 11 | URL user information is separated from destination host | Implemented and verified | Implemented and verified | analysis.rs EF-0010 | ;  |
| 12 | Supported domain relationships are represented | Implemented and verified | Implemented and verified | domain_analysis.rs | ;  |
| 13 | Internationalised domains are appropriately qualified | Partially implemented | Implemented and verified | domain_analysis.rs | domain_analysis::tests::normalizes_idna_and_rejects_ip_or_invalid_host_input;  |
| 14 | Forms are examined statically | Implemented and verified | Implemented and verified | html_examination.rs | ;  |
| 15 | Remote resources are examined without loading | Partially verified | Implemented and verified | html_examination.rs | tests/e2e/packaged-runtime.mjs:no external page requests;  |
| 16 | Financial and credential content is observed contextually | Partially implemented | Partially implemented | content_analysis.rs | EF-0011–EF-0013 content tests, forwarded_sections_are_retained_as_historical_context_and_do_not_trigger_change_rules; Contextual recognition remains conservative English patterns; quoted, forwarded, signature, disclaimer and alternative-representation roles are incomplete. |
| 17 | Text observations preserve supporting excerpts | Partially implemented | Partially implemented | content_analysis.rs | contextual range mapping tests, Operation False Invoice test; Exact decoded UTF-8 ranges are captured, but some charset/HTML-derived references do not map to original contributors. |
| 18 | Ordinary terms do not automatically establish maliciousness | Implemented and verified | Implemented and verified | analysis.rs; content_analysis.rs | ;  |
| 19 | Supported language and context limitations are documented | Implemented and verified | Implemented and verified | docs/task-004d3/ | ;  |
| 20 | Rules use typed registry and contract | Implemented and verified | Implemented and verified | analysis.rs | ;  |
| 21 | Explicit evaluation states are preserved | Implemented and verified | Implemented and verified | analysis.rs | ;  |
| 22 | Finding identity and order are deterministic | Implemented and verified | Implemented and verified | analysis.rs | ;  |
| 23 | Findings have actual supporting evidence | Partially implemented | Partially implemented | analysis.rs; content_analysis.rs | analysis rule tests, API integration test, Operation False Invoice browser workflow; Some HTML-derived findings still carry broader MIME-level source references rather than exact token ranges. |
| 24 | Priority and confidence are distinct | Implemented and verified | Implemented and verified | analysis.rs | ;  |
| 25 | Alternatives and recommendations are provided | Implemented and verified | Implemented and verified | analysis.rs | ;  |
| 26 | Repeated artefact occurrences retain provenance | Partially implemented | Partially implemented | content_analysis.rs | repeated_plain_urls_keep_distinct_decoded_and_encoded_occurrences; Repeated plain-text URL occurrences are distinct; all HTML/domain/text artefact categories do not yet expose exact per-occurrence ranges. |
| 27 | Decoded content provenance is accurate | Partially implemented | Partially implemented | content_analysis.rs; evidence.rs | quoted_printable_maps_literals_escapes_and_soft_breaks, base64_maps_decoded_bytes_to_supporting_quartets, source-viewer.component.spec.ts: non-contiguous ranges; Direct UTF-8 and QP/Base64 transfer mappings are supported; general charset, HTML, MBOX-container and embedded-message mappings remain incomplete. |
| 28 | Indicators presents supported artefacts | Partially implemented | Implemented and verified | email-forensics-ui app.component.html | packaged-runtime browser workflow: URL and contextual indicators;  |
| 29 | Message view remains readable | Partially verified | Implemented and verified | email-forensics-ui app.component.html | packaged-runtime browser screenshot suite;  |
| 30 | Analysis consumes authoritative backend results | Implemented and verified | Implemented and verified | analysis.rs; API | ;  |
| 31 | Existing forensic functionality is preserved | Partially verified | Implemented and verified | all repositories | cargo test --workspace --locked, npm test, packaged browser runtime, extension bridge runtime;  |
| 32 | Original evidence is unchanged | Partially verified | Implemented and verified | investigation.rs; fixtures | evidence hash tests, packaged-runtime Operation False Invoice hash assertions;  |
| 33 | Security controls remain intact | Partially verified | Implemented and verified | SECURITY.md; server API | server security tests, packaged-runtime no external requests, bridge cross-session denial;  |
| 34 | Relevant regression tests pass | Implemented and verified | Implemented and verified | Rust/UI suites | cargo test --workspace --locked, Angular npm test, packaged browser runtime;  |
| 35 | Operational catalogue matches executable registry | Implemented and verified | Implemented and verified | task-004d3/operational-rule-catalogue.json | ;  |
| 36 | Required documentation is available | Implemented and verified | Implemented and verified | docs/task-004d docs/task-004d2 docs/task-004d3 docs/task-004d4 | ;  |
| 37 | Runtime and VSIX are available | Not verified | Implemented and verified | target/task-004d4/runtime; VSIX | release runtime build, VSIX package validation, packaged runtime smoke;  |
| 38 | Outstanding release gates are documented | Implemented and verified | Implemented and verified | target/task-004d4/runtime; vscode-email-forensics/email-forensics-0.1.0.vsix | ;  |
| 39 | Remaining limitations are accurately identified | Implemented and verified | Implemented and verified | docs/task-004d4/13-completion-report.md | final acceptance matrix source audit;  |

## Decision

**Original TASK 004D remains partially complete.** The 9 partial criteria still represent functional gaps, chiefly non-UTF-8/HTML/container provenance, complete HTML source mapping, and broader contextual scope. The final matrix does not treat documentation or packaging as implementation. Installed-editor acceptance and fresh dependency advisory status are reported as separate release gates.

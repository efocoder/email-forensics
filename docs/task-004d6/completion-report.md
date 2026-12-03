# TASK 004D.6 completion report

## Acceptance result

- Original criteria: 39.
- D.5 baseline: 30 implemented and verified; 9 partially implemented.
- D.6 result: **35 implemented and verified; 4 partially implemented; 0 partially verified; 0 unverified.**
- Rows moved to implemented and verified: 1, 5, 6, 9 and 23.
- Rows improved but still partial: 16, 17, 26 and 27.
- TASK 004D remains **partially complete**. TASK 004E must not begin under the original acceptance scope.

The per-row before/after statuses, source locations, tests, results and limitations are in [final-acceptance-matrix.json](final-acceptance-matrix.json); the criterion-specific action log is [remediation-register.json](remediation-register.json).

## Implemented changes

- Removed rejection of an otherwise parseable message solely because body bytes are not UTF-8. The original evidence remains byte-preserved; `structured` is a readable lossy derivative, while body decoding uses the declared charset.
- Added bounded HTML source-tag alignment beside html5ever. It records raw attribute value ranges for aligned href/src/action/formaction/resource attributes and keeps raw HTML attribute spelling distinct from parser-decoded URL values. It fails closed on tag-sequence ambiguity.
- Added plain absolute URL component spans after validating source slices against the standards-aware parsed URL.
- Added decoded representation ranges for HTML attribute URLs and domain/host ranges associated with direct plain-text URL observations.
- Added distinct EF-0009 displayed-text and href supporting artefacts; the href navigates to its exact aligned decoded HTML attribute range.
- Added regressions for Windows-1252 decoding, malformed transfer and invalid UTF-8 states, repeated HTML href values, entity-encoded values, validated URL component spans, and contextual excerpt slicing.
- Updated packaged browser assertions to check Body-first source navigation rather than a stale Indicators detail-panel expectation.

No rule identifiers or versions changed, and no dependencies were added. The compiled registry remains **13 rules**, EF-0001 through EF-0013. EF-0009 remains v2 and EF-0010 through EF-0013 remain v1.

## Verified deliverables

- Rust workspace: 108 tests passed; strict Clippy and release build passed.
- Angular: 26 tests, architecture lint and production build passed.
- Packaged browser: passed, including D.6 exact href selection and prior D.5 Body/Raw contextual navigation; no external browser requests observed in the exercised workflow.
- The final development-browser `npm run test:e2e` attempt was blocked before its four cases ran because the offline Cargo cache lacks `multiversion`, a locked `encoding_rs 0.8.41` dependency. This does not change the passing packaged-runtime browser result.
- Extension: 3 tests, strict TypeScript check, workspace parity and packaged bridge integration passed.
- VSIX archive integrity passed; packaged runtime and graphical assets are present.
- Original Operation False Invoice SHA-256 and MD5 matched the declared values before examination; packaged browser checks preserved its evidence hash.

## Packages and screenshots

- Runtime: `email-forensics/target/task-004d6/runtime/` — 6,106,077 bytes total; server executable 5,320,064 bytes.
- VSIX: `vscode-email-forensics/email-forensics-0.1.0.vsix` — 3,773,160 bytes.
- Genuine packaged-browser captures: `email-forensics-ui/docs/screenshots/task-004d6/`.

The browser workflow is not installed-editor GUI acceptance. Fresh advisory scans remain blocked by the previously recorded DNS failures. See [verification-report.md](verification-report.md) and [remaining-limitations-and-scope-decisions.md](remaining-limitations-and-scope-decisions.md).

## Final decision

TASK 004D is not fully functional or fully accepted. Four original functional criteria remain partial, so further TASK 004D remediation is required before TASK 004E. Installed-editor GUI acceptance, current advisory verification and overall platform release readiness also remain separate outstanding gates.

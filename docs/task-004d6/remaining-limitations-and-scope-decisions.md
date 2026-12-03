# Remaining limitations and scope decisions

No acceptance criterion has been removed or narrowed. The original TASK 004D remains partial with criteria 16, 17, 26 and 27 outstanding.

## Remaining functional work

- **Criterion 16 — contextual financial and credential observations:** English pattern evaluation remains conservative. Quotation and forwarding conventions, signatures, disclaimers, and duplicate HTML/plain-text alternatives are not comprehensively classified. Current tests cover specific positive and negative cases, not universal language understanding.
- **Criterion 17 — supporting excerpts:** Plain UTF-8 excerpts have exact decoded ranges and QP/Base64 cases can carry transfer contributors. HTML-derived contextual text does not yet have a complete source-to-derived mapping that the viewer can resolve. Non-UTF-8 exact original mapping remains unavailable.
- **Criterion 26 — repeated artefact occurrences:** Plain URLs, URL host observations and supported HTML attribute occurrences retain separate ranges. Some multiple matches in one sentence, contextual references, srcset candidates and HTML text URLs still share broader references or do not expose an individual exact range.
- **Criterion 27 — decoded-content provenance:** Direct UTF-8 and transfer-decoding mappings are supported; aligned HTML attribute values have exact positions in decoded HTML. Full HTML text token mapping, general charset-to-original mapping, MBOX reconstruction/unescaping mapping and embedded-message mapping remain incomplete.

## HTML location semantics

html5ever 0.39.0 remains authoritative for tokenisation and decoded attribute values. Its public `TokenSink` callback does not provide consumed-source offsets. D.6 therefore adds a bounded lexical location pass and accepts locations only while the start-tag stream agrees in strict sequence with html5ever. It does not resynchronise by searching later repeated tag names. The location pass supplies attribute-value spans, including raw entity spellings, for aligned tags. Ambiguity removes the exact location and is exposed as `html_source_location_alignment_unavailable`.

This is not a general HTML parser and does not claim exact text-token spans, complete DOM associations, or computed CSS visibility. Derived hyperlink display text remains a derived parser observation with broader supporting structure precision.

## Precise remaining remediation

To satisfy all 39 original criteria without a scope change, the next focused work must:

1. Provide a standards-compatible, independently validated source mapping for HTML text tokens and derived text, or keep those references explicitly broad.
2. Add reliable charset conversion contributor maps for currently supported encodings, including replacement/lossy behavior.
3. Preserve source mappings through supported MBOX reconstruction/unescaping and embedded-message transfer decoding.
4. Give every repeated textual artefact occurrence an individual exact decoded range where supported, and avoid reporting a containing sentence as an exact token range.
5. Improve, test and document current/quoted/forwarded/signature/disclaimer and multipart-alternative role boundaries while preserving ambiguity.

These are still implementation tasks; documentation alone does not satisfy them. No material scope revision has been assumed.

## Separate release gates

- **Installed-editor acceptance:** not verified. Reproduce through an isolated VS Code profile, install the final VSIX and visually exercise the custom editor, native source opening/highlighting, runtime lifecycle, theme, multiple messages and supporting navigation. VSIX installation, extension-host tests and browser screenshots are not equivalent to GUI acceptance.
- **Fresh dependency advisories:** not verified as current. RustSec and npm refreshes were blocked by DNS in D.5; no new network state justified an identical retry.
- **Platform release readiness:** not established. Functional acceptance, editor acceptance, advisory currency and overall release readiness remain separate.

## Manual editor checklist

Use an isolated editor profile, install `vscode-email-forensics/email-forensics-0.1.0.vsix`, open `email-forensics-ui/tests/e2e/fixtures/operation-false-invoice.eml`, and verify the custom editor opens. Navigate to EF-0013 and select its financial and verification-avoidance references; inspect URL Body selection, Raw quoted-printable contributors, Body restoration and exact precision labels. Open the repeated-HREF fixture/test evidence, switch themes, open two EMLs simultaneously, open the original source, and verify the fixture SHA-256/MD5 are unchanged. Record the tested editor build and GUI screenshots. Do not use the user's existing profile.

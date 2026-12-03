# TASK 004D.5 — remediation and acceptance

This is a focused implementation pass over the original TASK 004D acceptance matrix. It preserves all 39 original criteria and the 13-rule registry. The D.4 baseline is retained in `../task-004d4/09-original-task-004d-acceptance-matrix.json`.

The machine-readable work queue is [`remediation-register.json`](remediation-register.json). The final criterion-by-criterion result is [`10-original-task-004d-final-acceptance-matrix.json`](10-original-task-004d-final-acceptance-matrix.json).

Implemented in this pass:

- Plain-text URL ranges are captured at extraction time and scoped to a stable decoded representation. Verified transfer mappings supply original contributors where possible.
- URL selections navigate to the exact Body occurrence. Switching to Raw highlights actual encoded contributor ranges individually; switching back restores the decoded selection.
- Forwarded-message separators classify subsequent content as historical within the conservative supported boundary set.
- Packaged browser acceptance verifies Operation False Invoice references, source hashes and no external page requests.

The original task remains **partially complete**. Exact HTML token and derived-text mapping, general character-set mappings, comprehensive MBOX/embedded byte mappings and full browser-equivalent form/HTML associations remain unresolved. See the final matrix; documenting these gaps does not satisfy them.

## Documents

- `01-acceptance-gap-assessment.md` — D.4 baseline and phase decisions.
- `02-source-provenance-remediation.md` — extraction-time URL range mapping.
- `03-html-and-url-source-mapping.md` — URL coverage and HTML location limits.
- `04-container-and-character-set-provenance.md` — charset, MBOX and embedded-message audit.
- `05-evidence-viewer-navigation-remediation.md` — Body/Raw selection behavior.
- `06-contextual-analysis-remediation.md` — forwarded-context correction.
- `07-ground-truth-and-regression-tests.md` — fixtures and actual tests.
- `08-security-and-resource-verification.md` — security bounds and offline checks.
- `09-installed-editor-acceptance.md` — isolated VS Code attempt and environment result.
- `10-original-task-004d-final-acceptance-matrix.*` — all 39 criteria.
- `11-verification-report.md` and `12-final-completion-report.md` — verification and decision.

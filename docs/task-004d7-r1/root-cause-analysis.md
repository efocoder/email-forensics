# Root cause analysis

## Pipeline result

The failure occurred in the extension host bridge, before the Rust analysis response reached Angular:

1. Rust `identity_auth` parsing and message-scoped analysis still produced typed identity, authentication and alignment observations.
2. Axum `POST /api/v1/evidence/{id}/analysis` returned those observations. The browser-hosted packaged app rendered them for Operation False Invoice.
3. Angular `ForensicApi.analysis()` calls the canonical `/analysis` endpoint.
4. The VS Code bridge allowlist accepted only the legacy `/analyse` endpoint. It rejected `/analysis` with the bridge's disallowed-operation error. The GET `/authentication` route remained allowed, explaining why the Headers tab continued to show authentication headers.
5. `loadAuthenticationAnalysis()` caught the bridge error and left `analysisReport` unset. The Authentication template unconditionally rendered its empty-result messages, so an API failure was presented as absence of evidence.

## Introduction point

The route mismatch is confirmed in the current source. Its precise introduction date cannot be established: the extension repository has no HEAD commit and the implementation is uncommitted. The D.7 bridge integration exercised only the legacy `/analyse` alias and checked that it returned an array; it did not exercise the Angular client's canonical `/analysis` request or assert typed authentication fields. This was the coverage gap that allowed the defect to remain.

## Corrections

- The bridge allowlist now accepts evidence-scoped POST requests to both `/analysis` and the legacy `/analyse` alias.
- The bridge now supplies the JSON `null` request body for both supported routes.
- Bridge unit and runtime tests assert typed authentication, identity and alignment observations through `/analysis`, while retaining legacy alias coverage and cross-evidence denial.
- The Angular Authentication view now distinguishes loading, loaded, error, unsupported-header and no-reported-header states. It does not present failed retrieval as a negative observation and provides an explicit retry action.
- The existing Rust parser, API contract, semantic styling and Authentication layout remain unchanged.

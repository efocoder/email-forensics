# 07 — Analysis API contract

Additive authenticated endpoint: `POST /api/v1/evidence/{id}/analysis`. It returns the Rust `AnalysisReport` with `contract_version`, actual registered rule metadata, scoped evaluations, findings, structural observations and parser diagnostics. Findings expose evidence references for existing contextual viewer resolution. Per-message evaluation records expose explicit state, reason and finding IDs.

The existing `POST /api/v1/evidence/{id}/analyse` route remains as a compatibility adapter returning the previous flat finding array. New clients should use `/analysis`. Both endpoints use the existing session authorization, bounded blocking worker permit and service error handling.

The Angular service defines the contract types and calls the typed endpoint. The Analysis view renders only engine-returned observations, interpretations, alternatives, limitations and recommendations, and links returned references through the existing viewer navigation. It does not infer findings in the browser. The service API shape is additive; server route authorization is unchanged.

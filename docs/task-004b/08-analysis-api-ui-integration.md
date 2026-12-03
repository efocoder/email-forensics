# 08 — Analysis API and UI integration

The existing authenticated endpoint `POST /api/v1/evidence/{id}/analysis` adds `identity_observations`, `authentication_observations` and `alignment_observations` to the current report. The change is additive under contract version 1; existing `/analyse` remains a legacy adapter. Existing session isolation and evidence-reference resolution remain in force.

The Angular Authentication view requests analysis when selected, scopes the result to the selected MBOX message, presents original and parsed identity values, individual reported mechanisms/services/properties and alignment states, and calls the existing evidence resolver for source links. Analysis interpretation remains Rust-only. Missing/malformed states are shown as distinct text. The view explicitly states authentication is reported, not independently verified.

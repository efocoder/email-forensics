# API and UI integration

The authenticated `POST /api/v1/evidence/{id}/analysis` response adds `text_segments`, `contextual_observations`, `contextual_relationships` and `contextual_analysis_incomplete`. The API remains v1 and the structures are additive. Axum integration verifies the arrays and 13-rule registry.

Indicators includes a compact “Contextual content observations” section with type, request/context classification, excerpt, matched text, relationship note, limitations and a source action. Analysis continues to use backend findings in the existing master-detail layout; Angular performs no pattern matching or interpretation. Source action resolves the available MIME evidence reference. Exact decoded range highlighting is explicitly deferred to D.4.

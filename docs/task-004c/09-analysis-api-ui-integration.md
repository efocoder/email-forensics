# Analysis API and UI integration

The authenticated `POST /api/v1/evidence/{id}/analysis` response retains contract version 1 and adds message-scoped `routing_observations`, `routing_continuity`, `temporal_observations` and `reported_intervals`. Existing analysis findings and rule evaluation arrays remain in the same report. The route examination endpoint also exposes extended `RoutingHop` fields.

The Angular API types mirror these fields. The Mail Routing view continues to use its existing Visual Route cards and Hop Table. Its displayed timestamps, intervals, attribution and temporal rows now consume engine-returned values; the view no longer makes forensic timestamp/continuity calculations from browser date parsing. Route ordering remains the engine’s reported occurrence order. The compact Temporal Observations section appears within Mail Routing, without adding a tab.

Analysis findings remain in the existing master-detail view. Each finding’s supporting header references remain individually selectable and drive the existing Evidence Viewer navigation. UI string formatting is not forensic logic. New response arrays are optional in frontend types for legacy mocks/compatibility; the current Rust server emits them.

No external navigation, DNS, reputation or server verification is performed.

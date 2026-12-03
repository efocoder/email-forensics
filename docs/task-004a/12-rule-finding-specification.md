# 12 — Rule and finding specification

Proposed contract only; not current implementation. Implement the minimum in 004F before expanding rules.

## Rule evaluation

Each rule has stable ID/version, name/category, purpose, supported evidence scope, required inputs and bounded evaluation. It receives a read-only AnalysisContext for one evidence/message and returns one explicit state:

- triggered: evidence supports one or more observations;
- not-triggered: fully evaluated and condition absent;
- not-applicable: outside supported evidence scope;
- insufficient-evidence: required information unavailable or ambiguous;
- error: evaluation failed with safe diagnostic code.

Missing data is not a negative result. Errors must not be silently treated as false. Rules are deterministic and independently unit-testable. No external network, dynamic scripts or hidden cross-session cache.

## Proposed result fields

| Field | Meaning |
|---|---|
| finding_id | Stable within evaluation/scope; not identity of a real-world incident |
| rule_id, rule_version | Attribution to compiled logic |
| evidence_id, message_id, MIME scope | Prevent cross-evidence mixing |
| observation | Directly supported statement and source refs/precision |
| investigative_priority | Review urgency with rationale |
| observation_confidence | Confidence that extraction reflects bytes |
| interpretation | Qualified possible significance, never conclusion |
| interpretation_confidence | Strength of explanation; not probability unless validated |
| alternatives | Plausible explanations from the same observation |
| verification_actions | Investigator-led checks; no automatic lookups |
| limitations | Parser, evidence and reference caveats |
| status | Engine evaluation; later investigator assessment is separate |

## Priority and confidence semantics

Priority may be Critical only where narrowly defensible; otherwise High, Medium, Low or Informational. It guides attention, not maliciousness scoring.

Confidence may be High, Moderate, Low or Indeterminate and must state whether it applies to observation or interpretation. It is qualitative unless calibration methodology is validated; no percentages.

Example: confidence may be high that a header contains dkim=fail but indeterminate that the signature actually fails cryptographic verification or proves sender intent.

## Observation versus interpretation

- Observation: parsed From domain differs from Reply-To domain, each linked to the source header.
- Interpretation: replies may be directed to another domain.
- Alternative: approved CRM, mailing list or third-party sender may use a different reply address.
- Verification: compare with independently established contacts or sending-system configuration.
- Investigator conclusion: human-authored after reviewing additional evidence.

The engine must not assert malicious intent, verified sender identity or criminal responsibility from an unverified observation. Do not call reported auth independently verified.

## Aggregation

Keep different rule/scope triggers distinct. Group only same rule/version/scope when every occurrence/reference remains visible. Never count same-source derivations as independent corroboration. Stable ordering: evidence/message scope, category, rule ID, source offset.

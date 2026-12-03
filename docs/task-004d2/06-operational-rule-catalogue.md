# Operational rule catalogue

The machine-readable [catalogue](operational-rule-catalogue.json) is generated/checked against executable registry metadata. It contains ten actual operational rules: EF-0001 through EF-0008 unchanged, EF-0009 v2, and EF-0010 v1.

## EF-0009 v2 — Displayed hyperlink host differs from destination

Triggers only when static anchor/area text parses as an absolute URL and the destination parses as absolute or resolves against the first valid observed base, and both hosts can be compared. Matching hosts do not trigger; non-URL labels, invalid destinations and unresolved relatives do not establish mismatch. If the HTML evidence cannot be examined, applicability/evidence states remain explicit. Observation confidence reflects the parsed strings; interpretation confidence is limited because redirects, tracking and third-party hosting can be legitimate. References identify the containing MIME entity, not exact text spans.

## EF-0010 v1 — URL user information contains hostname-like text

Triggers when a parsed URL has a hostname-like username component differing from its parser-derived destination host. Missing/unparsed URLs or absent host information are insufficient/non-applicable according to the compiled rule. The finding does not disclose the user-information value, and does not establish intent. Legitimate credentials or unusual URLs are alternatives. Observation confidence is based on parser outputs; interpretation confidence is low. The source reference is MIME-entity precision.

Priority and confidence are assigned by rule metadata; neither is a maliciousness score. Structured alternatives, limitations and recommendations are part of the shared finding contract. No additional rules were added for ordinary external URLs, Punycode, IP literals, third-party domains or remote images.

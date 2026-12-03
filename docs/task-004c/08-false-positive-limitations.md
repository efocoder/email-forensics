# False-positive and interpretation limitations

- Received headers are message claims and can be forged, incomplete or inserted at different trust stages. No trusted boundary is established by order or provider-looking names.
- Hostname match/discontinuity is string-based. Aliases, load balancing, relays, NAT and formatting differences can explain apparent changes; no transmission is inferred between cards.
- An IP reported in a From clause is not assigned to By. Multiple clause IPs remain ambiguous. No neighboring-hop address propagation occurs.
- IP classification covers a documented code subset only. `other_or_unclassified` must not be read as globally reachable.
- Negative timestamps can result from clock skew/configuration or inaccurate reporting. They do not prove trace manipulation.
- Date headers are claimed message dates; they are not submission or receipt times. Queueing, drafts, deferred sending and clock errors are plausible.
- DKIM signature timestamps are unverified parameters; the engine does not fetch keys or verify signatures. ARC-Seal time does not validate an ARC chain.
- Timestamp parsing is a conservative subset, unknown timezone abbreviations/offsets remain indeterminate, fractional comparisons are partial and interval math is whole seconds.
- No arbitrary “extended delay” threshold or current-time comparison is used.

The recommendations are investigative suggestions only. There is no automatic network enrichment or external contact.

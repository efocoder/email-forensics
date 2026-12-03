# Relationship semantics

## Ordering and continuity

Header occurrence order defines the reported structure; dates never reorder it. Continuity records `reported_endpoint_match`, `discontinuous` or `indeterminate` and carries references to both headers where a pair exists. The check is hostname-string correspondence only; it does not establish that two names identify the same server.

## Time

Comparability is `comparable`, `partially_comparable`, `indeterminate`, `invalid` or `unavailable`. Numeric/known-zone second-precision timestamps can be compared. Fractional precision is retained but current interval math is whole-second, therefore partial. Unknown `-0000`, absent timestamps and malformed values are not used as definitive comparisons. The interval is signed and bound to adjacent structural hops and both source header references.

Date/Received and DKIM-expiration/creation rules compare only the source instances documented in the rule catalogue. They do not establish actual message submission or receipt time. No threshold for “long delay” is defined, so long intervals remain descriptive.

## Scope

Analysis is message-scoped. The engine does not infer intermediate hops, trust boundaries, historical endpoint ownership, network latency, true origin or intentional header manipulation.

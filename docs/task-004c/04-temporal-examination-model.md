# Temporal examination model

`TemporalObservation` keeps source category, header name and occurrence, original value, parsed UTC form, whole-second Unix value, original offset, precision, parse status, comparability, limitation and header reference. Implemented sources are Message Date, Received timestamps, DKIM signature `t`/`x`, and ARC-Seal `t` where the existing parser exposes it. Filesystem and import timestamps are not mixed into message transmission comparisons.

The parser accepts a bounded RFC-style month-name date subset, numeric offsets and UT/UTC/GMT. It preserves `-0000` as unknown offset and does not normalize it. Invalid dates/offsets remain malformed. It does not apply the investigator’s local timezone. Fractional seconds are preserved in normalized display text, but calculations currently use whole seconds and are marked `partially_comparable`; second-precision values can be comparable. Unknown or unsupported forms do not yield fabricated UTC values.

Intervals are produced for adjacent Received occurrences in original header order only. Signed seconds are later-positioned timestamp minus earlier-positioned timestamp according to the implementation’s stable structural pair; negative values are retained. They are reported timestamp differences, not network latency. The API also returns a comparative Date observation and derived analysis findings when their exact documented preconditions hold.

No rule reads the current clock. No future-timestamp finding is generated. A DKIM `t`/`x` relationship is a comparison of reported numeric values only and does not verify the signature.

# 02 — Identity examination model

`IdentityObservation` retains `IdentityRole`, field name/occurrence, unfolded observed value, parsed values, parse state, evidence/message IDs and an `EvidenceReference`. Each value retains observed text, display name and decoded display name, address/local part, observed domain, IDNA ASCII comparison form, Unicode form, parse status and limitation.

The parser does not prove address existence, ownership, sender identity or organizational relationship. It preserves repeats as separate observations. Multiple addresses inside a field are retained; EF-0002 deliberately declines ambiguous pairings. A valid empty Return-Path is represented separately from malformed input.

Domain normalization uses `idna` 1.1.0 strict conversion and lowercases only the ASCII comparison domain. Local parts remain case-preserving. IP literals are not run through domain comparison. There is no public suffix list, DNS lookup, or confusable-script verdict.

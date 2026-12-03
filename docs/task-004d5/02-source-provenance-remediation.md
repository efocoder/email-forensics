# Source provenance remediation

`UrlObservation` now carries `representation_id`, `decoded_range_utf8_bytes`, `original_supporting_ranges`, and `source_reference_precision`. The Rust extractor assigns the decoded UTF-8 byte range directly from the regex match. Punctuation trimming adjusts the captured end before the observation is emitted. No post-extraction search is used.

When the body is UTF-8 and the transfer map is available, the map resolver translates the target byte range into exact identity/literal runs and encoded contributors. Quoted-printable soft breaks naturally produce multiple source ranges. Encoded octets and Base64 quartets remain supporting contributors, not exclusive character maps. If the mapping is absent or incomplete, the exact decoded range remains available while the original mapping is labelled unavailable.

Repeated plain-text URLs preserve separate occurrences and distinct decoded/source ranges. The Operation False Invoice confirmation URL is verified against its actual decoded occurrence and QP contributor ranges.

This pass does not yet attach equivalent ranges to every derived domain, invoice, financial destination, email/IP artefact, or HTML attribute/text observation. Those references remain at their previous, sometimes MIME-level precision.
